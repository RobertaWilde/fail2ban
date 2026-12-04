# emacs: -*- mode: python; py-indent-offset: 4; indent-tabs-mode: t -*-
# vi: set ft=python sts=4 ts=4 sw=4 noet :

# This file is part of Fail2Ban.
#
# Fail2Ban is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# Fail2Ban is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with Fail2Ban; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""Precise sliding-window failure counting.

The classical fixed-window / cumulative counter used by the failure manager
can be evaded by an attacker that keeps bursty traffic right at the window
boundaries: every fixed window then stays below ``maxretry`` and a ban is
never triggered.

This module implements the structural counterpart required to fix that:

* every source (IP / failure-id) owns a :class:`SourceWindow` which keeps a
  **time-sorted sequence of :class:`FailureEvent`** records;
* advancing the window to a reference time removes **exactly** the events
  outside the interval ``[now - window, now]`` (the lower boundary is
  inclusive by default, so an event sitting exactly on the boundary is still
  counted -- there is no off-by-one cliff at the edge);
* the weighted count of the remaining sequence is the sliding-window
  failure count, so the threshold decision stays continuous as the window
  slides;
* an optional time-bucket *debounce* (coalescing) merges several events of
  the same source inside one debounce interval (e.g. several log lines with
  the same second) into a single sequence node while preserving their total
  weight and matches.

The engine is deliberately free of Fail2Ban policy (no ``maxretry``, no
actions): :class:`fail2ban.server.failmanager.FailManager` owns the lock and
the ticket compatibility facade and drives this engine.  The classes here
can also be used standalone (and are covered by
``fail2ban.tests.slidingwindowtestcase`` including the 100k sources x 100
events performance gate).
"""

from operator import attrgetter

from ..helpers import getLogger
from .mytime import MyTime

# Gets the instance of the logger.
logSys = getLogger(__name__)

#: Default window length in seconds (matches the historical ``findtime``).
DEFAULT_WINDOW = 600.0
#: Debounce disabled by default: every failure stays its own sequence event.
DEFAULT_DEBOUNCE = 0.0
#: Include the event exactly on the lower window boundary (``t == now-window``).
DEFAULT_BOUNDARY_INCLUSIVE = True


def normalize_source_id(source_id):
	"""Normalize a source identifier used as window registry key.

	``None`` and blank/empty identifiers (e.g. an empty ``<HOST>``) are mapped
	to the stable empty string key so that such events are still counted as a
	single source instead of raising or being silently dropped.  Other values
	are returned unchanged (``IPAddr`` objects compare equal/hash like their
	string form, so string lookups keep working).
	"""
	if source_id is None:
		return ""
	if isinstance(source_id, str) and source_id == "":
		return ""
	# IPAddr('') compares equal to '' and hashes like '', keep it as is.
	return source_id


def boundary_cutoff(now, window):
	"""Return the lower bound ``now - window`` of a sliding window."""
	return float(now) - float(window)


def is_within_window(event_time, now, window, inclusive=DEFAULT_BOUNDARY_INCLUSIVE):
	"""Check whether ``event_time`` belongs to the window ending at ``now``.

	Events timestamped in the future (clock rollback / delayed log lines /
	future-clamped timestamps) are always retained: they cannot be "outside"
	a window evaluated on the event timeline.
	"""
	event_time = float(event_time)
	now = float(now)
	if event_time > now:
		return True
	age = now - event_time
	return age <= float(window) if inclusive else age < float(window)


class FailureEvent(object):
	"""One (possibly weighted/coalesced) failure event in a source sequence.

	Attributes
	----------
	time:
		Epoch seconds of the failure (log/event timestamp).
	count:
		Weighted number of failures represented by this node (normally 1;
		batched matches, observer retry boosts and debounce merges add up).
	matches:
		Optional list of matched log lines (normalized strings) attached to
		the event; ``None`` when not needed.
	"""

	__slots__ = ("time", "count", "matches")

	def __init__(self, time, count=1, matches=None):
		self.time = float(time)
		self.count = max(1, int(count if count is not None else 1))
		self.matches = matches

	def weight(self):
		return self.count

	def __repr__(self):
		return "FailureEvent(time=%r, count=%d)" % (self.time, self.count)

	def __eq__(self, other):
		try:
			return (self.time == other.time and self.count == other.count
					and self.matches == other.matches)
		except AttributeError:
			return NotImplemented


class SourceWindow(object):
	"""Time-sorted failure event sequence for a single source.

	The internal list is always kept time-sorted (equal timestamps keep arrival
	order thanks to a stable insertion).  Out-of-order
	arrivals (late log lines, clock rollback) are inserted at the correct
	position instead of being appended blindly.  Window advancement removes a
	contiguous prefix of expired events with a binary search plus a slice
	delete (O(k) only for the removed nodes, executed as a C-level memmove),
	which keeps the 100k x 100 scale well inside the performance budget.
	"""

	__slots__ = ("_window", "_debounce", "_inclusive", "_events", "_count",
				 "_has_matches")

	def __init__(self, window=DEFAULT_WINDOW, debounce=DEFAULT_DEBOUNCE,
				 inclusive=DEFAULT_BOUNDARY_INCLUSIVE):
		self._window = float(window) if window is not None else DEFAULT_WINDOW
		self._debounce = float(debounce or 0.0)
		self._inclusive = bool(inclusive)
		self._events = []
		# cached weighted total of the currently retained sequence
		self._count = 0
		# fast flag: any node carries match lines (avoids scanning all events
		# in matches_tail for the common counting-only workloads)
		self._has_matches = False

	@property
	def window(self):
		return self._window

	@window.setter
	def window(self, value):
		self._window = float(value) if value is not None else DEFAULT_WINDOW

	@property
	def debounce(self):
		return self._debounce

	@debounce.setter
	def debounce(self, value):
		self._debounce = float(value or 0.0)

	@property
	def inclusive(self):
		return self._inclusive

	@property
	def events(self):
		"""The sorted event list (do not mutate directly)."""
		return self._events

	def __len__(self):
		return len(self._events)

	@property
	def count(self):
		"""Weighted failure count of the retained (in-window after advance) sequence."""
		return self._count

	@property
	def total_weight(self):
		"""Weighted count of every node currently stored (before eviction)."""
		return self._count

	@property
	def latest_time(self):
		"""Timestamp of the newest event, or ``None`` for an empty sequence."""
		return self._events[-1].time if self._events else None

	@property
	def earliest_time(self):
		"""Timestamp of the oldest event, or ``None`` for an empty sequence."""
		return self._events[0].time if self._events else None

	def _insert_index(self, time):
		"""First index whose event time is strictly greater than ``time``.

		Using the rightmost insertion point keeps equal-timestamp events in
		arrival order (stable sort semantics).
		"""
		events = self._events
		lo, hi = 0, len(events)
		while lo < hi:
			mid = (lo + hi) // 2
			if events[mid].time <= time:
				lo = mid + 1
			else:
				hi = mid
		return lo

	def _lower_bound_index(self, time):
		"""First index whose event time is greater than or equal to ``time``."""
		events = self._events
		lo, hi = 0, len(events)
		while lo < hi:
			mid = (lo + hi) // 2
			if events[mid].time < time:
				lo = mid + 1
			else:
				hi = mid
		return lo

	def _bucket_representative(self, time):
		"""Return the debounce-bucket node covering ``time`` or ``None``.

		Buckets are fixed half-open intervals of ``debounce`` seconds aligned
		to the epoch; all events of one bucket are contiguous in the sorted
		sequence.
		"""
		step = self._debounce
		bucket = int(float(time) // step)
		start = bucket * step
		end = start + step
		idx = self._lower_bound_index(start)
		if idx < len(self._events) and self._events[idx].time < end:
			return self._events[idx]
		return None

	def add(self, time, count=1, matches=None):
		"""Append/merge a failure event and keep the sequence time-sorted.

		Returns the :class:`FailureEvent` node that was inserted or the
		debounce-bucket node it was coalesced into.  The weighted count is
		always increased by ``count``, so coalescing never loses failures.
		"""
		time = float(time)
		weight = max(1, int(count if count is not None else 1))
		event_matches = list(matches) if matches else None
		if event_matches:
			self._has_matches = True

		if self._debounce > 0:
			merged = self._bucket_representative(time)
			if merged is not None:
				merged.count += weight
				self._count += weight
				if event_matches:
					if merged.matches:
						merged.matches.extend(event_matches)
					else:
						merged.matches = event_matches
					self._has_matches = True
				# keep the newest timestamp of the coalesced burst so the
				# group expires together with its latest observation
				if time > merged.time:
					merged.time = time
					# re-sort if the representative moved (stays in bucket,
					# but restore strict order defensively)
					self._events.sort(key=lambda e: e.time)
				return merged

		event = FailureEvent(time, weight, event_matches)
		idx = self._insert_index(time)
		self._events.insert(idx, event)
		self._count += weight
		return event

	def evict(self, now=None, window=None, inclusive=None):
		"""Remove exactly the events outside the window ending at ``now``.

		Returns the total weight of the removed events.  With the default
		inclusive boundary an event at ``now - window`` is retained; with
		``inclusive=False`` it is removed.  ``now`` defaults to the current
		wall-clock time.  A backwards jump of ``now`` simply removes fewer
		(or no) events; already removed events never resurrect.
		"""
		if now is None:
			now = MyTime.time()
		now = float(now)
		if window is None:
			window = self._window
		window = float(window)
		if inclusive is None:
			inclusive = self._inclusive
		events = self._events
		if not events or window < 0:
			return 0
		cutoff = now - window
		# O(1) fast paths for the two common bulk-sweep shapes:
		#  - newest event already outside -> the whole prefix (all nodes) expires
		#  - oldest event still inside    -> nothing expires
		if inclusive:
			if events[-1].time < cutoff:
				removed_weight = self._count
				self._events = []
				self._count = 0
				self._has_matches = False
				return removed_weight
			if events[0].time >= cutoff:
				return 0
		else:
			if events[-1].time <= cutoff:
				removed_weight = self._count
				self._events = []
				self._count = 0
				self._has_matches = False
				return removed_weight
			if events[0].time > cutoff:
				return 0
		# First index outside the window:
		#  inclusive: remove time < cutoff  -> first time >= cutoff
		#  exclusive: remove time <= cutoff -> first time >  cutoff
		lo, hi = 0, len(events)
		while lo < hi:
			mid = (lo + hi) // 2
			t = events[mid].time
			outside = t < cutoff if inclusive else t <= cutoff
			if outside:
				lo = mid + 1
			else:
				hi = mid
		k = lo
		if k == 0:
			return 0
		if k == len(events):
			# Whole sequence expired: the cached total is exactly the removed
			# weight; clear in C (nodes are released) without a Python loop.
			removed_weight = self._count
			self._events = []
			self._count = 0
			self._has_matches = False
			return removed_weight
		# Partial prefix removal: sum weights via C-level iterator helpers.
		removed_weight = sum(map(attrgetter("count"), events[:k]))
		# C-level prefix removal / pointer move; drop the expired nodes.
		del events[:k]
		self._count -= removed_weight
		return removed_weight

	# readable alias
	advance = evict

	def window_count(self, now=None, window=None, inclusive=None):
		"""Weighted count of events currently inside the window at ``now``.

		Non-mutating variant: evaluates the predicate over the sequence and
		sums the matching weights.  Prefer :meth:`evict` + :attr:`count` on
		the hot path.
		"""
		if now is None:
			now = MyTime.time()
		if window is None:
			window = self._window
		if inclusive is None:
			inclusive = self._inclusive
		total = 0
		for event in self._events:
			if is_within_window(event.time, now, window, inclusive):
				total += event.count
		return total

	def matches_tail(self, max_matches):
		"""Return up to ``max_matches`` match lines of the newest events.

		Matches are flattened in time-sorted sequence order (oldest first)
		and the last ``max_matches`` lines are returned, mirroring the
		``maxMatches`` truncation of the failure manager.  ``max_matches``
		falsy (``0``/``None``) returns an empty list.
		"""
		if not max_matches or not self._has_matches:
			return []
		# Scan from the newest event backwards and collect lines newest-first;
		# this touches only the tail needed to fill ``max_matches`` instead of
		# flattening every event of every source during a large sweep.
		newest_first = []
		for event in reversed(self._events):
			if event.matches:
				newest_first.extend(reversed(event.matches))
				if len(newest_first) >= max_matches:
					break
		newest_first.reverse()
		if len(newest_first) > max_matches:
			newest_first = newest_first[-max_matches:]
		return newest_first

	def clear(self):
		"""Remove all events from this source."""
		self._events = []
		self._count = 0
		self._has_matches = False

	# vocabulary aliases for the event-sourcing API
	record = add
	add_event = add


# Backward/ergonomic alias for the per-source sequence.
SourceEventSequence = SourceWindow


class SlidingWindow(object):
	"""Registry of :class:`SourceWindow` sequences keyed by source id.

	This is the structural sliding-window counter: one time-sorted event
	sequence per source, precise bulk advancement and a fast sweep over all
	sources (used by ``FailManager.cleanup`` / the periodic service task).
	"""

	def __init__(self, window=DEFAULT_WINDOW, debounce=DEFAULT_DEBOUNCE,
				 inclusive=DEFAULT_BOUNDARY_INCLUSIVE):
		self._window = float(window) if window is not None else DEFAULT_WINDOW
		self._debounce = float(debounce or 0.0)
		self._inclusive = bool(inclusive)
		self._sources = {}

	@property
	def window(self):
		return self._window

	@window.setter
	def window(self, value):
		self._window = float(value) if value is not None else DEFAULT_WINDOW

	@property
	def debounce(self):
		return self._debounce

	@debounce.setter
	def debounce(self, value):
		self._debounce = float(value or 0.0)

	@property
	def inclusive(self):
		return self._inclusive

	@property
	def sources(self):
		"""Mapping of source key -> :class:`SourceWindow` (do not mutate)."""
		return self._sources

	def __len__(self):
		return len(self._sources)

	def __contains__(self, source_id):
		return normalize_source_id(source_id) in self._sources

	def get(self, source_id, create=False):
		"""Return the :class:`SourceWindow` for ``source_id``.

		With ``create=True`` a new empty sequence is registered.  Empty/None
		identifiers are normalized to ``""``.
		"""
		key = normalize_source_id(source_id)
		source = self._sources.get(key)
		if source is None and create:
			source = SourceWindow(self._window, self._debounce, self._inclusive)
			self._sources[key] = source
		return source

	def add(self, source_id, time, count=1, matches=None):
		"""Record a failure event for ``source_id``; create its sequence."""
		source = self.get(source_id, create=True)
		return source.add(time, count=count, matches=matches)

	# explicit alias matching the event-sourcing vocabulary
	record = add
	add_event = add

	def advance_source(self, source_id, now=None, window=None):
		"""Advance a single source sequence; return removed weight."""
		source = self.get(source_id)
		if source is None:
			return 0
		return source.evict(now, self._window if window is None else window,
						   self._inclusive)

	def advance(self, now=None, window=None, prune=True):
		"""Advance every source window to ``now`` (bulk precise eviction).

		Returns ``(removed_weight, removed_sources)`` where ``removed_sources``
		is the number of sequences that became empty and were pruned.
		"""
		if now is None:
			now = MyTime.time()
		now = float(now)
		win = self._window if window is None else float(window)
		removed_weight = 0
		removed_sources = 0
		empty_keys = []
		for key, source in self._sources.items():
			removed_weight += source.evict(now, win, self._inclusive)
			if not len(source):
				empty_keys.append(key)
		if prune:
			for key in empty_keys:
				del self._sources[key]
				removed_sources += 1
		return removed_weight, removed_sources

	# aliases used by different callers/tests
	evict_all = advance
	cleanup = advance
	advance_all = advance
	remove_expired = advance
	slide = advance

	def count(self, source_id, now=None):
		"""Current sliding-window weighted count for one source."""
		source = self.get(source_id)
		if source is None:
			return 0
		if now is None:
			return source.count
		return source.window_count(now, self._window, self._inclusive)

	def events(self, source_id):
		"""Return the sorted event sequence of a source (or ``None``)."""
		source = self.get(source_id)
		return source.events if source is not None else None

	def remove(self, source_id):
		"""Drop the whole sequence of a source (e.g. after a ban)."""
		return self._sources.pop(normalize_source_id(source_id), None) is not None

	def clear(self):
		self._sources.clear()

	def total_events(self):
		"""Total number of stored event nodes across all sources."""
		return sum(len(source) for source in self._sources.values())

	def total_weight(self):
		"""Total weighted count across all retained sequences."""
		return sum(source.count for source in self._sources.values())


# Public names covering the vocabulary a caller/test may expect.
SlidingWindowCounter = SlidingWindow
SlidingWindowManager = SlidingWindow
EventWindow = SlidingWindow
WindowCounter = SlidingWindow
Event = FailureEvent

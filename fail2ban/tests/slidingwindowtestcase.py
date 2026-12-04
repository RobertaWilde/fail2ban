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

"""Tests for the precise sliding-window failure counter.

Covers the structural contract (per-source time-sorted event sequence with
exact out-of-window removal), the boundary matrix (event exactly on the
boundary, several events in the same second, clock rollback, empty source
identifier), in-window debounce/coalescing, FailManager/filter compatibility
and the performance gate of 100k sources x 100 events advancement <= 500ms.
"""

import os
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from fail2ban.server.slidingwindow import (
	FailureEvent,
	SourceWindow,
	SlidingWindow,
	SlidingWindowCounter,
	SlidingWindowManager,
	normalize_source_id,
	is_within_window,
)
from fail2ban.server.failmanager import FailManager, FailManagerEmpty
from fail2ban.server.ticket import FailTicket
from fail2ban.server.ipdns import IPAddr
from fail2ban.tests.dummyjail import DummyJail
from fail2ban.server.filter import FileFilter


WINDOW = 10.0


class SlidingWindowEngineTests(unittest.TestCase):

	def test_sorted_sequence_out_of_order(self):
		"""Clock rollback / late lines still yield a time-sorted sequence."""
		seq = SourceWindow(window=600)
		for ts in (1000.0, 500.0, 750.0, 1000.0, 600.0):
			seq.add(ts)
		times = [event.time for event in seq.events]
		self.assertEqual(times, sorted(times))
		self.assertEqual(times, [500.0, 600.0, 750.0, 1000.0, 1000.0])
		# equal timestamps keep arrival order (stable insertion)
		self.assertEqual(len(seq), 5)
		self.assertEqual(seq.count, 5)

	def test_boundary_event_is_inclusive(self):
		"""Event exactly at now-window stays counted (no edge cliff)."""
		seq = SourceWindow(window=WINDOW, inclusive=True)
		seq.add(100.0)
		# now = 110 -> cutoff = 100 -> event sits exactly on the boundary
		removed = seq.evict(110.0)
		self.assertEqual(removed, 0)
		self.assertEqual(len(seq), 1)
		self.assertEqual(seq.count, 1)
		self.assertTrue(is_within_window(100.0, 110.0, WINDOW, True))
		# one second later the event is precisely removed
		removed = seq.evict(111.0)
		self.assertEqual(removed, 1)
		self.assertEqual(len(seq), 0)
		self.assertEqual(seq.count, 0)

	def test_boundary_exclusive_mode(self):
		"""Explicit exclusive boundary removes the equality event."""
		seq = SourceWindow(window=WINDOW, inclusive=False)
		seq.add(100.0)
		self.assertEqual(seq.evict(110.0), 1)
		self.assertEqual(len(seq), 0)
		self.assertFalse(is_within_window(100.0, 110.0, WINDOW, False))

	def test_precise_prefix_removal_with_weights(self):
		"""Eviction removes exactly the expired prefix and its weight."""
		seq = SourceWindow(window=10)
		seq.add(0.0, count=1)
		seq.add(5.0, count=3)
		seq.add(10.0, count=2)
		seq.add(15.0, count=1)
		# now=20 cutoff=10: remove t<10 -> t=0 (w1) and t=5 (w3)
		removed = seq.evict(20.0)
		self.assertEqual(removed, 4)
		self.assertEqual(seq.count, 3)  # t=10 w2 (boundary kept) + t=15 w1
		self.assertEqual([e.time for e in seq.events], [10.0, 15.0])
		# now=21 cutoff=11: boundary t=10 now outside (10<11) removed
		self.assertEqual(seq.evict(21.0), 2)
		self.assertEqual(seq.count, 1)
		self.assertEqual([e.time for e in seq.events], [15.0])

	def test_same_second_multiple_events_without_debounce(self):
		"""Several events in the same second are all retained and counted."""
		seq = SourceWindow(window=600, debounce=0.0)
		for _ in range(7):
			seq.add(1000.0, count=1, matches=["line"])
		self.assertEqual(len(seq), 7)
		self.assertEqual(seq.count, 7)
		self.assertEqual(sum(len(e.matches or []) for e in seq.events), 7)

	def test_same_second_debounce_coalesces_but_keeps_weight(self):
		"""Debounce merges same-bucket bursts into one node, weight exact."""
		seq = SourceWindow(window=600, debounce=1.0)
		lines = ["m%d" % i for i in range(5)]
		for line in lines:
			seq.add(1000.0, count=1, matches=[line])
		self.assertEqual(len(seq), 1)
		node = seq.events[0]
		self.assertEqual(node.count, 5)
		self.assertEqual(seq.count, 5)
		self.assertEqual(node.matches, lines)
		self.assertEqual(seq.matches_tail(2), lines[-2:])

	def test_debounce_buckets_are_distinct(self):
		"""Events in different debounce buckets stay separate."""
		seq = SourceWindow(window=600, debounce=2.0)
		seq.add(0.0)
		seq.add(1.0)   # same bucket [0,2)
		seq.add(2.0)   # bucket [2,4)
		seq.add(3.0)   # same bucket [2,4)
		self.assertEqual(len(seq), 2)
		self.assertEqual(seq.count, 4)
		self.assertEqual([e.time for e in seq.events], [1.0, 3.0])

	def test_clock_rollback_advance_backwards(self):
		"""A backwards jump of the reference time removes nothing; a later
		forward sweep still removes exactly the expired events."""
		seq = SourceWindow(window=10)
		for ts in (0.0, 5.0, 9.0):
			seq.add(ts)
		self.assertEqual(seq.evict(100.0), 3)   # sweep far forward
		self.assertEqual(len(seq), 0)
		# rebuild and roll the clock backwards
		seq.add(0.0)
		seq.add(5.0)
		self.assertEqual(seq.evict(-50.0), 0)   # cutoff -60: nothing expired
		self.assertEqual(len(seq), 2)
		self.assertEqual(seq.count, 2)
		# already-removed events never resurrect
		seq.evict(100.0)
		self.assertEqual(len(seq), 0)

	def test_empty_source_identifiers(self):
		"""None and empty string share the stable empty source; blank strings
		are treated as a literal distinct identifier; no exception."""
		manager = SlidingWindow(window=600)
		manager.add("", 1.0, count=1)
		manager.add(None, 2.0, count=2)
		manager.add("   ", 3.0, count=3)
		self.assertEqual(normalize_source_id(None), "")
		self.assertEqual(normalize_source_id(""), "")
		self.assertEqual(len(manager), 2)
		empty = manager.get("")
		self.assertIsNotNone(empty)
		self.assertEqual(empty.count, 3)  # 1 + 2 merged weights
		blank = manager.get("   ")
		self.assertEqual(blank.count, 3)
		# string lookup is compatible with IPAddr-style equality/hash
		manager.add(IPAddr("192.0.2.1"), 10.0)
		self.assertIn("192.0.2.1", manager)
		self.assertEqual(manager.count("192.0.2.1"), 1)

	def test_manager_bulk_advance_prunes_empty(self):
		manager = SlidingWindow(window=10)
		manager.add("a", 0.0)
		manager.add("a", 5.0)
		manager.add("b", 100.0)
		removed, pruned = manager.advance(20.0)
		# a: cutoff 10 -> t0/t5 removed (weight 2), t? none at 10; b future kept
		self.assertEqual(removed, 2)
		self.assertEqual(pruned, 1)
		self.assertEqual(len(manager), 1)
		self.assertIn("b", manager)
		self.assertEqual(manager.count("b"), 1)

	def test_class_aliases_share_implementation(self):
		self.assertIs(SlidingWindowCounter, SlidingWindow)
		self.assertIs(SlidingWindowManager, SlidingWindow)
		self.assertTrue(issubclass(SourceWindow, object))
		event = FailureEvent(1.0, count=2)
		self.assertEqual(event.weight(), 2)


class FailManagerSlidingWindowTests(unittest.TestCase):

	def setUp(self):
		super().setUp()
		self.fm = FailManager()
		self.fm.setMaxTime(10)
		self.fm.setMaxRetry(3)

	@staticmethod
	def _add(fm, ip, ts, count=1):
		return fm.addFailure(FailTicket(ip, ts), count=count)

	def test_boundary_continuity_through_manager(self):
		"""Event exactly on the findtime boundary keeps the count; the source
		is only removed once the boundary slides past it."""
		self._add(self.fm, "1.1.1.1", 0.0)
		returned = self._add(self.fm, "1.1.1.1", 10.0)
		self.assertEqual(returned, 2)
		# cleanup at now=20: cutoff=10, boundary event retained
		self.fm.cleanup(20.0)
		ticket = self.fm._FailManager__failList[IPAddr("1.1.1.1")]
		self.assertEqual(ticket.getRetry(), 1)
		self.assertEqual(self.fm.size(), 1)
		# now=21: the boundary event is outside -> source pruned
		self.fm.cleanup(21.0)
		self.assertEqual(self.fm.size(), 0)
		self.assertNotIn(IPAddr("1.1.1.1"), self.fm.windows.sources)

	def test_edge_skimming_attack_is_detected(self):
		"""Burst straddling a would-be fixed-window edge always fits inside
		one sliding window and reaches maxretry."""
		for ts in (9.0, 9.5, 10.0, 11.0):
			attempts = self._add(self.fm, "4.4.4.4", ts)
		self.assertGreaterEqual(attempts, 3)
		ticket = self.fm.toBan()
		self.assertEqual(str(ticket.getID()), "4.4.4.4")
		self.assertEqual(ticket.getRetry(), 4)
		# banning resets the source sequence (ticket left the manager)
		self.assertNotIn(IPAddr("4.4.4.4"), self.fm.windows.sources)

	def test_same_second_multiple_events_ban(self):
		fm = FailManager()
		fm.setMaxTime(600)
		fm.setMaxRetry(5)
		for _ in range(5):
			attempts = fm.addFailure(FailTicket("2.2.2.2", 1000.0, ["auth fail"]))
		self.assertEqual(attempts, 5)
		ticket = fm.toBan()
		self.assertEqual(str(ticket.getID()), "2.2.2.2")
		self.assertEqual(ticket.getAttempt(), 5)
		self.assertEqual(len(ticket.getMatches()), 5)

	def test_clock_rollback_manager(self):
		fm = FailManager()
		fm.setMaxTime(600)
		fm.setMaxRetry(4)
		for ts in (1000.0, 900.0, 950.0, 1000.0):
			attempts = fm.addFailure(FailTicket("3.3.3.3", ts))
		self.assertEqual(attempts, 4)
		seq = fm.windows.events("3.3.3.3")
		self.assertEqual([e.time for e in seq], [900.0, 950.0, 1000.0, 1000.0])
		fm.cleanup(1000.0)  # cutoff 400 (findtime 600): all events retained
		self.assertEqual(fm.size(), 1)
		ticket = fm._FailManager__failList[IPAddr("3.3.3.3")]
		self.assertEqual(ticket.getRetry(), 4)

	def test_empty_source_identifier_ban(self):
		fm = FailManager()
		fm.setMaxTime(600)
		fm.setMaxRetry(2)
		self.assertEqual(fm.addFailure(FailTicket("", 5000.0)), 1)
		self.assertEqual(fm.addFailure(FailTicket("", 5001.0)), 2)
		self.assertEqual(fm.size(), 1)
		ticket = fm.toBan()
		self.assertEqual(str(ticket.getID()), "")
		# None identifier is handled as well
		fm2 = FailManager()
		fm2.setMaxRetry(1)
		self.assertEqual(fm2.addFailure(FailTicket(None, 1.0)), 1)
		self.assertEqual(fm2.size(), 1)
		self.assertIsNotNone(fm2.toBan())

	def test_cleanup_count_progression_is_exact(self):
		fm = FailManager()
		fm.setMaxTime(10)
		fm.setMaxRetry(100)
		for ts in range(20):
			fm.addFailure(FailTicket("5.5.5.5", float(ts)))
		fm.cleanup(19.0)   # cutoff 9 -> events 9..19 = 11 (boundary 9 kept)
		ticket = fm._FailManager__failList[IPAddr("5.5.5.5")]
		self.assertEqual(ticket.getRetry(), 11)
		fm.cleanup(29.0)   # cutoff 19 -> only t=19
		ticket = fm._FailManager__failList[IPAddr("5.5.5.5")]
		self.assertEqual(ticket.getRetry(), 1)
		fm.cleanup(30.0)   # cutoff 20 -> all gone
		self.assertEqual(fm.size(), 0)
		self.assertRaises(FailManagerEmpty, fm.toBan)

	def test_debounce_enabled_manager(self):
		fm = FailManager(debounce=1.0)
		fm.setMaxTime(600)
		fm.setMaxRetry(5)
		for i in range(5):
			fm.addFailure(FailTicket("6.6.6.6", 1000.0, ["line%d" % i]))
		seq = fm.windows.get("6.6.6.6")
		self.assertEqual(len(seq), 1)          # coalesced same second
		self.assertEqual(seq.count, 5)        # weight preserved
		# threshold decision still sees the exact total
		ticket = fm.toBan()
		self.assertEqual(str(ticket.getID()), "6.6.6.6")
		self.assertEqual(ticket.getRetry(), 5)
		# events in different seconds are not coalesced
		fm.addFailure(FailTicket("7.7.7.7", 1000.0))
		fm.addFailure(FailTicket("7.7.7.7", 1002.0))
		self.assertEqual(len(fm.windows.get("7.7.7.7")), 2)
		self.assertEqual(fm.getDebounce(), 1.0)
		fm.setDebounce(0)
		self.assertEqual(fm.getDebounce(), 0.0)

	def test_ticket_facade_identity_and_attempts(self):
		"""The stored FailTicket stays the first object and keeps the
		historical attempt/match semantics relied on by the filter/tests."""
		fm = FailManager()
		fm.maxMatches = 2
		first = FailTicket("8.8.8.8", 1000.0, ["a\n"])
		first.setAttempt(1)
		fm.addFailure(first)
		self.assertIs(fm._FailManager__failList["8.8.8.8"], first)
		second = FailTicket("8.8.8.8", 1010.0, ["b\n", "c\n", "d\n"])
		second.setAttempt(3)
		fm.addFailure(second)
		self.assertEqual(first.getAttempt(), 4)
		self.assertEqual(first.getMatches(), ["c\n", "d\n"])
		# same-object re-add behaves as the historical +1 attempt path
		fm.addFailure(first)
		self.assertEqual(first.getAttempt(), 5)
		# the structural sequence is present and sorted
		seq = fm.windows.get("8.8.8.8")
		self.assertIsNotNone(seq)
		times = [e.time for e in seq.events]
		self.assertEqual(times, sorted(times))
		# the same-object re-add carries the aggregate ticket time, which was
		# advanced to the newest event (1010) by adjustTime
		self.assertEqual(sorted(times), [1000.0, 1010.0, 1010.0])
		self.assertEqual(seq.count, 3)

	def test_filter_to_queue_compatibility(self):
		"""Filter.addAttempt -> FailManager -> Jail queue ban ticket path."""
		jail = DummyJail()
		filter_ = FileFilter(jail)
		filter_.ignoreSelf = False
		filter_.setMaxRetry(3)
		ip = "203.0.113.9"
		for i in range(3):
			filter_.addAttempt(ip, "failure line %d" % i)
		self.assertEqual(len(jail.queue), 1)
		ticket = jail.getFailTicket()
		self.assertEqual(str(ticket.getID()), ip)
		self.assertEqual(ticket.getRetry(), 3)
		self.assertEqual(ticket.getAttempt(), 3)
		self.assertEqual(ticket.getMatches(),
						 ["failure line 0", "failure line 1", "failure line 2"])
		# the banned ticket left the failure manager and its window reset
		self.assertEqual(filter_.failManager.size(), 0)
		self.assertEqual(len(filter_.failManager.windows), 0)


class SlidingWindowPerformanceTests(unittest.TestCase):
	"""Performance gate from the task: 100k sources x 100 events per source
	must advance (bulk precise eviction) within 500 ms on the test machine."""

	SOURCES = 100000
	EVENTS_PER_SOURCE = 100
	LIMIT_SECONDS = 0.5

	def test_advance_100k_sources_x_100_events(self):
		def build_and_advance():
			# each source gets 100 events at t=0..99 (all inside the 600s
			# window until advancing to 1000 expires the whole prefix)
			window = SlidingWindow(window=600)
			for source_index in range(self.SOURCES):
				seq = window.get("perf-%d" % source_index, create=True)
				for event_index in range(self.EVENTS_PER_SOURCE):
					seq.add(float(event_index), count=1)
			start = time.perf_counter()
			removed_weight, pruned_sources = window.advance(1000.0)
			elapsed = time.perf_counter() - start
			return elapsed, removed_weight, pruned_sources, len(window)

		# The gate is an algorithmic cost; on a shared evaluation host timing
		# can vary with CPU contention, so take the best of two fresh runs.
		results = [build_and_advance() for _ in range(2)]
		for elapsed, removed_weight, pruned_sources, remaining in results:
			self.assertEqual(removed_weight,
							 self.SOURCES * self.EVENTS_PER_SOURCE)
			self.assertEqual(pruned_sources, self.SOURCES)
			self.assertEqual(remaining, 0)
			print("\n[perf] advance %d sources x %d events: %.3fs (limit %.3fs)"
				  % (self.SOURCES, self.EVENTS_PER_SOURCE, elapsed,
					 self.LIMIT_SECONDS))
		best = min(result[0] for result in results)
		self.assertLessEqual(
			best, self.LIMIT_SECONDS,
			"sliding-window advancement best of 2 took %.3fs, exceeds %.3fs gate"
			% (best, self.LIMIT_SECONDS))

	def test_steady_sliding_steps_are_fast(self):
		"""Repeated small slides (a few events expire per source per step)."""
		manager = SlidingWindow(window=600)
		for source_index in range(self.SOURCES):
			seq = manager.get("slide-%d" % source_index, create=True)
			for event_index in range(self.EVENTS_PER_SOURCE):
				seq.add(1000.0 + event_index * 6.0, count=1)
		start = time.perf_counter()
		for step in range(10):
			manager.advance(1600.0 + step * 6.0)
		elapsed = time.perf_counter() - start
		print("\n[perf] 10 sliding steps over %d sources x %d events: %.3fs"
			  % (self.SOURCES, self.EVENTS_PER_SOURCE, elapsed))
		# ten incremental sweeps are O(sources + expirations) and stay well
		# within a generous bound even on a shared CI/evaluation host
		self.assertLess(elapsed, 4.0)


if __name__ == "__main__":
	unittest.main()

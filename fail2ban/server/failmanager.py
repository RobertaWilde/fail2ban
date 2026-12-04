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

# Author: Cyril Jaquier
# 

__author__ = "Cyril Jaquier"
__copyright__ = "Copyright (c) 2004 Cyril Jaquier"
__license__ = "GPL"

from threading import Lock
import logging

from .ticket import FailTicket, BanTicket
from .slidingwindow import SlidingWindow
from ..helpers import getLogger, BgService

# Gets the instance of the logger.
logSys = getLogger(__name__)
logLevel = logging.DEBUG


class FailManager:
	
	def __init__(self, debounce=0.0):
		self.__lock = Lock()
		self.__failList = dict()
		self.__maxRetry = 3
		self.__maxTime = 600
		self.__failTotal = 0
		self.maxMatches = 5
		self.__bgSvc = BgService()
		# Sliding-window event sequences: one time-sorted FailureEvent
		# sequence per source id.  This is the authoritative counting
		# structure; __failList keeps the compatible FailTicket aggregate
		# view used by the filter/action/database layers.
		self.__windows = SlidingWindow(
			window=self.__maxTime, debounce=debounce)

	@property
	def windows(self):
		"""The :class:`~fail2ban.server.slidingwindow.SlidingWindow` engine.

		Exposed for structural inspection (per-source sorted event sequences)
		and the performance/edge-case tests.  All mutations from the running
		filter still go through :meth:`addFailure`/:meth:`cleanup`.
		"""
		return self.__windows

	def getWindow(self, fid):
		"""Return the per-source :class:`SourceWindow` sequence or ``None``."""
		return self.__windows.get(fid)

	def getEvents(self, fid):
		"""Return the time-sorted event list of a source or ``None``."""
		source = self.__windows.get(fid)
		return source.events if source is not None else None

	def setDebounce(self, value):
		"""Set the in-window burst debounce (coalescing bucket seconds).

		``0`` (default) keeps every failure as its own sequence event; a
		positive value coalesces events of the same source falling into the
		same debounce bucket while preserving their total weight.
		"""
		self.__windows.debounce = float(value or 0.0)

	def getDebounce(self):
		return self.__windows.debounce
	
	def setFailTotal(self, value):
		self.__failTotal = value
		
	def getFailTotal(self):
		return self.__failTotal
	
	def getFailCount(self):
		# may be slow on large list of failures, should be used for test purposes only...
		with self.__lock:
			return len(self.__failList), sum([f.getRetry() for f in list(self.__failList.values())])

	def setMaxRetry(self, value):
		self.__maxRetry = value
	
	def getMaxRetry(self):
		return self.__maxRetry
	
	def setMaxTime(self, value):
		self.__maxTime = value
		self.__windows.window = value
	
	def getMaxTime(self):
		return self.__maxTime

	def addFailure(self, ticket, count=1, observed=False):
		attempts = 1
		with self.__lock:
			fid = ticket.getID()
			unixTime = ticket.getTime()
			# Matches carried by THIS incoming ticket only (never the
			# aggregate of the stored ticket), so the event sequence stays
			# a faithful per-failure record without feedback duplication.
			eventMatches = None
			try:
				fData = self.__failList[fid]
				# if the same object - the same matches but +1 attempt:
				if fData is ticket:
					matches = None
					attempt = 1
					# same-object re-add (observer boost / self re-add): the
					# match lines already belong to the original event
					eventMatches = None
				else:
					# will be incremented / extended (be sure we have at least +1 attempt):
					matches = ticket.getMatches() if self.maxMatches else None
					attempt = ticket.getAttempt()
					if attempt <= 0:
						attempt += 1
					eventMatches = matches
				fData.adjustTime(unixTime, self.__maxTime)
				fData.inc(matches, attempt, count)
				# truncate to maxMatches:
				if self.maxMatches:
					matches = fData.getMatches()
					if len(matches) > self.maxMatches:
						fData.setMatches(matches[-self.maxMatches:])
				else:
					fData.setMatches(None)
			except KeyError:
				# not found - already banned - prevent to add failure if comes from observer:
				if observed or isinstance(ticket, BanTicket):
					return ticket.getRetry()
				# if already FailTicket - add it direct, otherwise create (using copy all ticket data):
				if isinstance(ticket, FailTicket):
					fData = ticket;
				else:
					fData = FailTicket.wrap(ticket)
				if count > ticket.getAttempt():
					fData.setRetry(count)
				self.__failList[fid] = fData
				# first event of a fresh source: keep this ticket's own lines
				eventMatches = ticket.getMatches() if self.maxMatches else None

			# Structural sliding-window bookkeeping: append one weighted event
			# to the per-source time-sorted sequence and advance that source
			# to the event timeline, precisely dropping out-of-window events.
			# The weighted window count becomes the authoritative retry count
			# (continuous across boundaries, no fixed-window reset cliff).
			self.__windows.add(fid, unixTime, count=count, matches=eventMatches)
			self.__windows.advance_source(fid, now=unixTime)
			source = self.__windows.get(fid)
			windowCount = source.count if source is not None else fData.getRetry()
			fData.setRetry(windowCount)

			attempts = fData.getRetry()
			self.__failTotal += 1

			if logSys.getEffectiveLevel() <= logLevel:
				# yoh: Since composing this list might be somewhat time consuming
				# in case of having many active failures, it should be ran only
				# if debug level is "low" enough
				failures_summary = ', '.join(['%s:%d' % (k, v.getRetry())
											  for k,v in  self.__failList.items()])
				logSys.log(logLevel, "Total # of detected failures: %d. Current failures from %d IPs (IP:count): %s"
							 % (self.__failTotal, len(self.__failList), failures_summary))

		self.__bgSvc.service()
		return attempts
	
	def size(self):
		return len(self.__failList)
	
	def cleanup(self, time):
		with self.__lock:
			# Slide every per-source event sequence to the reference time and
			# precisely evict events outside [time - maxTime, time].  Empty
			# sequences are pruned by the window engine.
			self.__windows.advance(time, self.__maxTime, prune=True)
			# Reconcile the compatible ticket facade with the surviving
			# sequences: sources without any in-window event are dropped.
			for fid in list(self.__failList.keys()):
				fData = self.__failList[fid]
				source = self.__windows.get(fid)
				if source is None or not len(source):
					del self.__failList[fid]
					continue
				fData.setRetry(source.count)
				latestTime = source.latest_time
				if latestTime is not None:
					fData.setTime(latestTime)
		self.__bgSvc.service()
	
	def delFailure(self, fid):
		with self.__lock:
			try:
				del self.__failList[fid]
			except KeyError:
				pass
			# drop the corresponding event sequence as well
			self.__windows.remove(fid)
	
	def toBan(self, fid=None):
		with self.__lock:
			for fid in ([fid] if fid is not None and fid in self.__failList else self.__failList):
				data = self.__failList[fid]
				if data.getRetry() >= self.__maxRetry:
					del self.__failList[fid]
					# the ticket leaves the failure manager for the action
					# layer; its event sequence is reset so a later failure
					# starts a fresh sliding window (as before this change).
					self.__windows.remove(fid)
					return data
		self.__bgSvc.service()
		raise FailManagerEmpty


class FailManagerEmpty(Exception):
	pass

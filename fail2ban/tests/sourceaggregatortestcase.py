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

import gc
import time
import unittest

from ..server.sourceaggregator import (
	DispositionLevel,
	DispositionPolicy,
	aggregate_failures,
)
from ..server.failmanager import FailManager
from ..server.mytime import MyTime
from ..server.ticket import FailTicket
from .dummyjail import DummyJail


class AggregateEdgeCases(unittest.TestCase):

	def _rows_by_key(self, report):
		return dict((row.aggregation_key, row) for row in report.rows)

	def testSameSubnetMultipleSources(self):
		report = aggregate_failures([
			{"source": "10.0.0.1"},
			{"source": "10.0.0.2"},
			{"source": "10.0.0.3"},
		])
		rows = self._rows_by_key(report)
		row = rows["subnet:10.0.0.0/24"]
		self.assertEqual(row.blast_radius, 3)
		self.assertEqual(row.disposition_level, DispositionLevel.THROTTLE)
		self.assertEqual(row.source, "10.0.0.1, 10.0.0.2, 10.0.0.3")
		# Each individual source remains a targeted L1 ban decision.
		for source in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
			self.assertEqual(report.source_level(source), DispositionLevel.BAN_SOURCE)

	def testEmptySource(self):
		for empty in ("", " ", None, b""):
			report = aggregate_failures([{"source": empty}])
			self.assertEqual(len(report.rows), 1)
			row = report.rows[0]
			self.assertEqual(row.source, "")
			self.assertEqual(row.aggregation_key, "source:")
			self.assertEqual(row.blast_radius, 0)
			self.assertEqual(row.disposition_level, DispositionLevel.ALLOW)
		# Empty source can still aggregate a known account/device.
		report = aggregate_failures([{"source": None, "account": "alice"}])
		rows = self._rows_by_key(report)
		self.assertEqual(rows["account:alice"].source, "")
		self.assertEqual(rows["account:alice"].blast_radius, 1)

	def testZeroImpact(self):
		report = aggregate_failures([{"source": ""}])
		self.assertTrue(report.is_monotonic())
		self.assertEqual(report.rows[0].blast_radius, 0)
		self.assertEqual(report.rows[0].disposition_level, DispositionLevel.ALLOW)
		self.assertEqual(report.rows[0].disposition, "allow")
		self.assertEqual(report.table, [{
			"source": "",
			"aggregation_key": "source:",
			"blast_radius": 0,
			"disposition_level": 0,
		}])

	def testAggregationKeyConflict(self):
		# The same literal value used for different key kinds must not merge.
		report = aggregate_failures([{
			"source": "10.0.0.1",
			"account": "shared",
			"device": "shared",
		}])
		keys = set(row.aggregation_key for row in report.rows)
		self.assertIn("account:shared", keys)
		self.assertIn("device:shared", keys)
		self.assertNotIn("shared", keys)

		# An account that looks exactly like a subnet also remains namespaced.
		report = aggregate_failures([{
			"source": "10.0.0.1",
			"account": "10.0.0.0/24",
		}])
		keys = set(row.aggregation_key for row in report.rows)
		self.assertIn("account:10.0.0.0/24", keys)
		self.assertIn("subnet:10.0.0.0/24", keys)

		# Conflicting account data on one source aggregates both identities,
		# instead of silently overwriting one of them.
		report = aggregate_failures([
			{"source": "10.0.0.1", "account": "alice"},
			{"source": "10.0.0.1", "account": "bob"},
		])
		self.assertEqual(report.source_row("10.0.0.1").blast_radius, 2)
		self.assertIn("account:alice", self._rows_by_key(report))
		self.assertIn("account:bob", self._rows_by_key(report))

	def testHistoricalIdentitiesAccumulateOnOneSource(self):
		failManager = FailManager()
		failManager.setMaxRetry(100)
		for i in range(12):
			failManager.addFailure(FailTicket(
				"203.0.113.10", MyTime.time(),
				data={"user": "user-%d" % i, "device": "device-%d" % i}))
		failData = next(iter(
			failManager._FailManager__failList.values()))
		report = aggregate_failures([failData])
		self.assertEqual(report.source_row("203.0.113.10").blast_radius, 12)
		self.assertEqual(
			report.source_level("203.0.113.10"), DispositionLevel.REVIEW)

	def testMonotonicDispositionPolicy(self):
		policy = DispositionPolicy()
		levels = [policy.level_for(i) for i in range(21)]
		self.assertEqual(levels, sorted(levels))
		self.assertEqual(levels[0], DispositionLevel.ALLOW)
		self.assertEqual(levels[1], DispositionLevel.BAN_SOURCE)
		self.assertEqual(levels[3], DispositionLevel.THROTTLE)
		self.assertEqual(levels[10], DispositionLevel.REVIEW)
		self.assertRaises(ValueError, DispositionPolicy, (
			(0, DispositionLevel.BAN_SOURCE),
			(1, DispositionLevel.ALLOW),
		))

	def testTableShape(self):
		report = aggregate_failures([
			{"source": "10.0.0.1", "account": "alice", "device": "phone"},
			{"source": "10.0.0.2", "account": "alice", "device": "phone"},
		])
		for row in report.table:
			self.assertEqual(set(row), {
				"source", "aggregation_key", "blast_radius", "disposition_level"})
		self.assertIn("source", report.format_table())
		self.assertIn("aggregation key", report.format_table())
		self.assertIn("blast radius", report.format_table())
		self.assertIn("disposition level", report.format_table())


class AggregatePerformance(unittest.TestCase):

	def test100kSourcesUnder500ms(self):
		records = [
			{
				"source": "10.%d.%d.%d" % ((i >> 16) & 255, (i >> 8) & 255, i & 255),
				"account": "user-%d" % i,
				"device": "device-%d" % i,
			}
			for i in range(1, 100001)
		]
		# Warm the interpreter/caches, then measure the required aggregation pass.
		gc.collect()
		aggregate_failures(records)
		gc.collect()
		start = time.perf_counter()
		report = aggregate_failures(records)
		elapsed = time.perf_counter() - start
		self.assertLessEqual(elapsed, 0.500)
		self.assertEqual(len(report.rows), 300391)
		self.assertTrue(report.is_monotonic())


class ActionsImpactProtection(unittest.TestCase):

	def testSharedSourceSuppressesAutoBan(self):
		jail = DummyJail()
		ticket = FailTicket(
			"203.0.113.10", MyTime.time(),
			data={
				"accounts": set("user-%d" % i for i in range(10)),
				"devices": set("device-%d" % i for i in range(10)),
			})
		jail.putFailTicket(ticket)
		self.assertEqual(jail.actions._Actions__checkBan(), 0)
		self.assertEqual(jail.actions.banManager.size(), 0)
		self.assertEqual(
			jail.actions.getImpactAssessment().source_level("203.0.113.10"),
			DispositionLevel.REVIEW)

	def testTargetedSourceStillBans(self):
		jail = DummyJail()
		jail.putFailTicket(FailTicket("203.0.113.11", MyTime.time()))
		self.assertEqual(jail.actions._Actions__checkBan(), 1)
		self.assertEqual(jail.actions.banManager.size(), 1)
		self.assertEqual(
			jail.actions.getImpactAssessment().source_level("203.0.113.11"),
			DispositionLevel.BAN_SOURCE)

#
# Copyright (c) SAS Institute Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#


"""
How the reason of a failed cook gets from the cook process to its parent.
"""
import os
import signal
import time

from rmake_test import rmakehelp
from testutils import mock

from rmake.worker.chroot import cook


class CookFailureTest(rmakehelp.RmakeHelper):
    def _failedCook(self, message):
        """The results of a cook that raises an exception with this message."""
        def _cookTrove(*args, **kw):
            raise RuntimeError(message)
        self.mock(cook, '_cookTrove', _cookTrove)
        self.buildCfg.root = self.cfg.root
        name, version, flavor = self.getNVF('foo:source')
        _, pid, buildInfo = cook.cookTrove(
            self.buildCfg, None, mock.MockObject(), name, version, [flavor],
            None)
        # as the chroot server does: nothing is read before the process ends
        deadline = time.time() + 20
        while time.time() < deadline:
            results = cook.getResults(*buildInfo)
            if results:
                return results
            time.sleep(.05)
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        self.fail('the cook process did not end')

    def testShortReason(self):
        results = self._failedCook('no such file')
        self.assertEqual(results.getExitStatus(), 1)
        self.assertFalse(results.isBuildSuccess())
        self.assertIn('no such file', str(results.getFailureReason()))

    def testReasonLargerThanAPipe(self):
        # a pipe holds 64 KiB on Linux
        message = 'start ' + 'caf\u00e9 ' * 100000 + 'end'
        results = self._failedCook(message)
        self.assertEqual(results.getExitStatus(), 1)
        # assertIn would print both texts
        self.assertTrue(message in str(results.getFailureReason()))

import unittest
from unittest.mock import patch

from check_recursor import releases, poll


class RecursorWatchTests(unittest.TestCase):
    def test_stable_versions_by_branch(self):
        index = ''.join(f'<a href="pdns-recursor-{v}.tar.xz">' for v in
                        ['5.4.9', '5.4.10', '5.5.0', '6.0.0-rc1', '5.5.1-alpha1'])
        self.assertEqual(releases(index, (5, 4, 9)), ((5, 4, 10), (5, 5, 0)))
        with self.assertRaises(RuntimeError):
            releases('', (5, 4, 9))

    def test_no_data_is_not_ok(self):
        for status in (1, 2, 3):
            with patch('subprocess.check_output', return_value=f'"{status} message"'):
                self.assertEqual(poll('5.4.9'), status)
        with patch('subprocess.check_output', return_value=''):
            with self.assertRaises(RuntimeError):
                poll('5.4.9')

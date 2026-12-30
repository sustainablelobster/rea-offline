"""Exercise proposal retries against a real local origin and a fake GitHub CLI."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


PROPOSE = Path(__file__).resolve().parents[1]/'scripts/propose-update.sh'


class ProposalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.env = {'PATH': f"{self.work}:{os.environ['PATH']}", 'HOME': tmp.name,
                    'GIT_CONFIG_NOSYSTEM': '1'}
        self.git('init', '-q', '-b', 'main')
        self.git('init', '-q', '--bare', 'origin.git')
        self.git('remote', 'add', 'origin', str(self.work/'origin.git'))
        for name in ('inventory', 'discovery', 'providers', 'sources'):
            (self.work/f'{name}.json').write_text('{"tools":{"rea":{"version":"7.2.0"}}}')
        self.git('add', '*.json')
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'base')
        cli = self.work/'gh'
        cli.write_text('#!' + shutil.which('sh') + r"""
echo "$@" >> calls
case "$1 $2" in
  "pr list") echo "${STATE:-}" ;;
  "pr create") test "${FAIL:-}" != create ;;
  "run list") echo "${RUN:-}" ;;
  "workflow run") test "${FAIL:-}" != dispatch ;;
  *) exit 2 ;;
esac
""")
        cli.chmod(0o755)

    def git(self, *args):
        return subprocess.check_output(['git', *args], env=self.env, cwd=self.work, text=True).strip()

    def propose(self, success=True, **env):
        # A new scheduled run starts with the same base commit and resolved files.
        self.git('reset', '-q')
        calls = self.work/'calls'
        calls.write_text('')
        proc = subprocess.run(['bash', PROPOSE], cwd=self.work, env=self.env | env,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        return calls.read_text()

    def test_draft_and_dispatch_recovery(self):
        self.assertEqual(self.propose(), '')
        (self.work/'providers.json').write_text('{}')
        first = self.propose(False, FAIL='create')
        self.assertIn('pr create --draft --base main', first)
        self.assertNotIn('workflow run', first)
        head, ref = self.git('ls-remote', '--heads', 'origin').split()
        branch = ref.removeprefix('refs/heads/')
        retry = self.propose(False, FAIL='dispatch')
        self.assertIn(f'pr create --draft --base main --head {branch}', retry)
        self.assertIn(f'workflow run candidate.yml --ref {branch}', retry)
        resume = self.propose(STATE='OPEN')
        self.assertNotIn('pr create', resume)
        self.assertIn(f'--commit {head}', resume)
        self.assertIn(f'workflow run candidate.yml --ref {branch}', resume)
        for state in ('OPEN', 'MERGED', 'CLOSED'):
            final = self.propose(STATE=state, RUN='123')
            self.assertNotIn('pr create', final)
            self.assertNotIn('workflow run', final)
        self.git('push', '-qf', 'origin', f'HEAD:{ref}')
        self.assertEqual(self.propose(False), '')


if __name__ == '__main__':
    unittest.main()

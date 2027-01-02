"""Exercise proposal retries against a real local origin and a fake GitHub CLI."""
import json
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
        (self.work/'packaging').mkdir()
        (self.work/'packaging/components.json').write_text('[]')
        (self.work/'packaging/ubuntu-snapshot').write_text('20261230T000000Z')
        self.git('add', '*.json', 'packaging')
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'base')
        cli = self.work/'gh'
        cli.write_text('#!' + shutil.which('sh') + r"""
echo "$@" >> calls
case "$1 $2" in
  "issue list") echo "${EXISTING:-}" ;;
  "issue create") exit 0 ;;
  "pr list") echo "${STATE:-}" ;;
  "pr create") test "${FAIL:-}" != create ;;
  "run list") echo "${RUN:-}" ;;
  "workflow run") test "${FAIL:-}" != dispatch ;;
  "api repos/test/rea/pulls/1") echo "$PR" ;;
  "api repos/test/rea/git/commits/"*) git show -s --format='{"parents":[{"sha":"%P"}],"tree":{"sha":"%T"}}' "${2##*/}" ;;
  "api --paginate")
    test "${FAIL:-}" != list || exit 1
    if test -n "${RACE_PUSH:-}"; then git push -qf origin "$RACE_PUSH"; fi
    echo "$ACTIVE" ;;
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

    def test_license_diff_in_update_body(self):
        (self.work/'inventory.json').write_text('{"tools":{"rea":{"version":"7.2.0","license":"MIT"}}}')
        (self.work/'sources.json').write_text('{"rea":{"sha256":"abc"},"example":{"license":"ISC"}}')
        proposal = self.propose()
        self.assertIn('rea — added MIT', proposal)
        self.assertIn('example — added ISC', proposal)

    def test_held_updates_and_dependency_summary(self):
        (self.work/'tmp').mkdir()
        (self.work/'tmp/held-updates.md').write_text('- tool held at 1.0.0 — missing dependency')
        self.assertIn('issue create', self.propose())
        self.assertNotIn('issue create', self.propose(EXISTING='12'))
        (self.work/'sources.json').write_text('{"old":{"reference":"shared-1.0.0"}}')
        self.git('add', 'sources.json')
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'shared')
        (self.work/'sources.json').write_text(
            '{"old":{"reference":"shared-1.0.0"},"new":{"reference":"shared-1.1.0","mitmdump_only":true}}')
        (self.work/'inventory.json').write_text('{"tools":{"rea":{"version":"7.2.1"}}}')
        (self.work/'packaging/components.json').write_text(
            '[{"name":"libpng","parent":"apktool","version":"2"}]')
        (self.work/'packaging/ubuntu-snapshot').write_text('20270101T000000Z')
        proposal = self.propose()
        self.assertIn('rea — 7.2.0 → 7.2.1', proposal)
        self.assertIn('apktool / libpng — added 2', proposal)
        self.assertIn('Rust / shared — added 1.1.0', proposal)
        self.assertIn('missing dependency', proposal)
        self.assertNotIn('issue create', proposal)

    def test_unexpected_changes_are_rejected(self):
        (self.work/'inventory.json').write_text('{}')
        (self.work/'README.md').write_text('original')
        self.git('add', 'README.md')
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org', 'commit', '-qm', 'readme')
        (self.work/'README.md').write_text('unrelated edits')
        self.assertEqual(self.propose(False), '')

    def test_release_tags(self):
        commit = self.git('rev-parse', 'HEAD')
        self.git('update-ref', 'refs/remotes/origin/main', commit)
        self.git('tag', 'v7.2.0')
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org',
                 'tag', '-a', 'v7.2.0-1', '-m', 'packaging revision')

        def valid(tag, sha=commit):
            result = subprocess.run(['bash', PROPOSE.with_name('check-tag.sh')], cwd=self.work,
                                    capture_output=True, env=self.env | dict(GITHUB_REF_NAME=tag, GITHUB_SHA=sha))
            return result.returncode == 0

        self.assertTrue(valid('v7.2.0'))
        self.assertTrue(valid('v7.2.0-1'))
        self.assertFalse(valid('v7.2.0', '1'*40))
        self.assertFalse(valid('v7.2.0-2'))  # missing tag
        for invalid in ['v7.2.0-0', 'v7.2.0-01', 'v7.2.0-rc1', 'v7.2.1', '7.2.0']:
            self.git('tag', invalid)
            self.assertFalse(valid(invalid))
        self.git('-c', 'user.name=Test', '-c', 'user.email=test@example.org',
                 'commit', '--allow-empty', '-qm', 'off main')
        self.git('tag', 'v7.2.0-2')
        self.assertFalse(valid('v7.2.0-2', self.git('rev-parse', 'HEAD')))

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

    def create_update(self):
        (self.work/'providers.json').write_text('{}')
        self.propose()
        self.head, self.ref = self.git('ls-remote', '--heads', 'origin').split()
        self.branch = self.ref.removeprefix('refs/heads/')

    def cleanup(self, *, state='closed', merged=False, author='github-actions[bot]', repo='test/rea',
                branch=None, head=None, active=(), success=True, **env):
        pr = {'state': state, 'merged': merged, 'user': {'login': author}, 'base': {'ref': 'main'},
              'head': {'sha': head or self.head, 'ref': branch or self.branch, 'repo': {'full_name': repo}}}
        proc = subprocess.run(['bash', PROPOSE.with_name('cleanup-update.sh'), '1', self.head],
                              cwd=self.work, capture_output=True, text=True,
                              env=self.env | dict(GITHUB_REPOSITORY='test/rea', PR=json.dumps(pr),
                                                  ACTIVE=json.dumps(active)) | env)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)

    def test_cleanup_and_retry_after_closure(self):
        for state in ('CLOSED', 'MERGED'):
            with self.subTest(state=state):
                self.create_update()
                self.cleanup(merged=state == 'MERGED')
                self.assertEqual(self.git('ls-remote', '--heads', 'origin'), '')
                self.cleanup(merged=state == 'MERGED')
                calls = self.propose(STATE=state)
                self.assertNotIn('pr create', calls)
                self.assertNotIn('workflow run', calls)
                self.assertEqual(self.git('ls-remote', '--heads', 'origin'), '')

    def test_cleanup_keeps_ineligible_branches(self):
        self.create_update()
        self.git('push', '-q', 'origin', f'{self.head}:refs/heads/automation/rea-other')
        refs = self.git('ls-remote', '--heads', 'origin')
        for case in (dict(state='open'), dict(author='human'), dict(repo='fork/rea'),
                     dict(branch='automation/rea-other'), dict(head='0'*40),
                     dict(active=[{'head': {'ref': self.branch}}]),
                     dict(active=[{'base': {'ref': self.branch}}]),
                     dict(FAIL='list', success=False)):
            with self.subTest(case=case):
                self.cleanup(**case)
                self.assertEqual(self.git('ls-remote', '--heads', 'origin'), refs)

    def test_cleanup_keeps_edits_before_and_after_closure(self):
        self.create_update()
        # Advance the branch between ls-remote and the push to exercise the lease.
        self.cleanup(RACE_PUSH=f'HEAD:{self.ref}', success=False)
        changed = self.git('rev-parse', 'HEAD')
        self.cleanup()
        self.assertEqual(self.git('ls-remote', '--heads', 'origin').split()[0], changed)
        # If the edit preceded closure, even the PR and event agree on the new tip.
        self.head = changed
        self.cleanup()
        self.assertEqual(self.git('ls-remote', '--heads', 'origin').split()[0], changed)

    def test_concurrent_deletion_is_harmless(self):
        self.create_update()
        self.cleanup(RACE_PUSH=f':{self.ref}')
        self.assertEqual(self.git('ls-remote', '--heads', 'origin'), '')


if __name__ == '__main__':
    unittest.main()

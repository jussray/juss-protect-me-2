import { execFileSync } from 'node:child_process';
import { appendFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const targets = {
  'jussray/juss-protect-me': { worker: 'juss-protect-me', host: 'protect.jussco.company' },
  'jussray/juss-protect-me-2': { worker: 'juss-protect-me-2', host: 'protect2.jussco.company' },
};
const SHA = /^[a-f0-9]{40}$/;
const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
const requireThat = (ok, detail) => { if (!ok) throw new Error(detail); };

export function validateGitHub({ repo, ref, expected, runSha, checkedOut, main, ci, environment }) {
  requireThat(Object.hasOwn(targets, repo), 'Unrecognized release source');
  requireThat(ref === 'refs/heads/main' && SHA.test(expected) &&
    [runSha, checkedOut, main].every(value => value === expected), 'Approved SHA must equal checked-out and current main');
  const run = ci?.workflow_runs?.[0];
  requireThat(run?.head_sha === expected && run.head_branch === 'main' && run.event === 'push' &&
    run.status === 'completed' && run.conclusion === 'success', 'Latest canonical CI must pass on this exact main SHA');
  requireThat(environment?.name === 'production' && environment.protection_rules?.some(rule =>
    rule.type === 'required_reviewers' && rule.prevent_self_review === true && rule.reviewers?.length > 0),
  'Production must require a reviewer and prohibit self-approval');
  return targets[repo];
}

export function uploadVersion(lines, worker) {
  const records = lines.trim().split('\n').map(line => JSON.parse(line)).filter(row => row.type === 'version-upload');
  requireThat(records.length === 1 && records[0].worker_name === worker &&
    UUID.test(records[0].version_id), 'Upload receipt must identify one version for the intended Worker');
  return records[0].version_id;
}

export function activeVersion(result) {
  const deployment = result?.deployments?.[0];
  const [version] = deployment?.versions ?? [];
  requireThat(deployment?.versions?.length === 1 && version.percentage === 100 &&
    UUID.test(version.version_id), 'Expected exactly one active version at 100%; no canary supersession');
  return version.version_id;
}

export function validateVersion(version, id, sha) {
  requireThat(version?.id === id && version.annotations?.['workers/tag'] === sha,
    'Cloudflare version does not carry the approved source SHA');
}

export function validateDomain(domains, host, worker) {
  requireThat(Array.isArray(domains) && domains.length === 1 && domains[0].hostname === host &&
    domains[0].service === worker && domains[0].environment === 'production' && domains[0].enabled === true,
  'Production custom domain does not point to the approved Worker in this account');
}

export function validatePublic(body, worker) {
  requireThat(body?.service === worker && body.state === 'serving' &&
    body.scope === 'this-worker-only' && body.otherSystemsProtected === false,
  'Canonical public status did not confirm the expected Worker and protection scope');
}

async function request(url, token, label) {
  const response = await fetch(url, {
    redirect: 'error', signal: AbortSignal.timeout(12000),
    headers: { accept: 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
  });
  requireThat(response.ok, label + ' returned HTTP ' + response.status);
  return response.json();
}
async function gate(e) {
  const repo = e.GITHUB_REPOSITORY?.toLowerCase();
  requireThat(Object.hasOwn(targets, repo) && e.GH_TOKEN && SHA.test(e.EXPECTED_SHA), 'Release inputs not available');
  const origin = 'https://api.github.com/repos/' + repo;
  const get = (path, label) => request(origin + path, e.GH_TOKEN, label);
  const [main, ci, environment] = await Promise.all([
    get('/git/ref/heads/main', 'GitHub main'),
    get('/actions/workflows/ci.yml/runs?branch=main&event=push&per_page=1&head_sha=' + e.EXPECTED_SHA, 'GitHub CI'),
    get('/environments/production', 'GitHub environment'),
  ]);
  return validateGitHub({ repo, ref: e.GITHUB_REF, runSha: e.GITHUB_SHA, expected: e.EXPECTED_SHA,
    checkedOut: execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(),
    main: main.object?.sha, ci, environment });
}
async function run(command, e) {
  const { worker, host } = await gate(e);
  if (command === 'gate') { console.log('Protected release preflight passed'); return; }
  requireThat(command === 'release', 'Unsupported release command');
  requireThat(/^[a-f0-9]{32}$/i.test(e.CLOUDFLARE_ACCOUNT_ID) && typeof e.CLOUDFLARE_API_TOKEN === 'string' &&
    /^[!-~]+$/.test(e.CLOUDFLARE_API_TOKEN), 'Cloudflare production account/token missing or malformed');
  const cfg = JSON.parse(await readFile('wrangler.jsonc', 'utf8'));
  requireThat(cfg.name === worker && !cfg.routes && !cfg.route, 'Worker target or route config changed; stop for review');
  const origin = 'https://api.cloudflare.com/client/v4/accounts/' + e.CLOUDFLARE_ACCOUNT_ID + '/workers';
  const script = '/scripts/' + worker;
  const cf = async (path) => {
    const payload = await request(origin + path, e.CLOUDFLARE_API_TOKEN, 'Cloudflare');
    requireThat(payload.success === true, 'Cloudflare did not confirm the request');
    return payload.result;
  };
  const smoke = async () => validatePublic(await request('https://' + host + '/api/status', null, 'Public status'), worker);
  const checkDomain = async () => validateDomain(await cf('/domains?hostname=' + host + '&service=' + worker), host, worker);
  await checkDomain();
  const previous = activeVersion(await cf(script + '/deployments'));
  await smoke();
  const dir = await mkdtemp(join(tmpdir(), 'protected-release-'));
  const outputFile = join(dir, 'upload.ndjson');
  const wrangler = (args, upload = false) => {
    // Do not expose the GitHub token to Wrangler. Do not echo provider output or bindings.
    const { GH_TOKEN, WRANGLER_OUTPUT_FILE_PATH, ...env } = e;
    const child = upload ? { ...env, WRANGLER_OUTPUT_FILE_PATH: outputFile } : env;
    try {
      execFileSync('./node_modules/.bin/wrangler', [...args, '--config', 'wrangler.jsonc'], {
        env: child, stdio: 'pipe', timeout: 120000, maxBuffer: 4 * 1024 * 1024,
      });
    } catch { throw new Error('Wrangler ' + args.slice(0, 2).join(' ') + ' failed; inspect provider deployment history before retrying'); }
  };
  try {
    wrangler(['versions', 'upload', '--keep-vars', '--tag', e.EXPECTED_SHA, '--message', 'git:' + e.EXPECTED_SHA], true);
    const id = uploadVersion(await readFile(outputFile, 'utf8'), worker);
    validateVersion(await cf(script + '/versions/' + id), id, e.EXPECTED_SHA);
    await gate(e);
    await checkDomain();
    requireThat(activeVersion(await cf(script + '/deployments')) === previous, 'Cloudflare production changed while staging');
    const summary = 'Source: ' + e.EXPECTED_SHA + '\nPrevious (rollback): ' + previous + '\nCandidate: ' + id + '\n';
    if (e.GITHUB_STEP_SUMMARY) await appendFile(e.GITHUB_STEP_SUMMARY, summary + '\n');
    console.log(summary);
    wrangler(['versions', 'deploy', id + '@100%', '--yes']);
    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        requireThat(activeVersion(await cf(script + '/deployments')) === id, 'Version not active yet');
        await checkDomain();
        await smoke();
        if (e.GITHUB_STEP_SUMMARY) await appendFile(e.GITHUB_STEP_SUMMARY, 'Verified at 100%; canonical public status passed.\n');
        return;
      } catch {
        if (attempt < 4) await delay(3000);
      }
    }
    throw new Error('Promotion was attempted but provider/live readback failed; inspect active version before retrying or rollback');
  } finally { await rm(dir, { recursive: true, force: true }); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { await run(process.argv[2], process.env); }
  catch (error) { console.error(error instanceof SyntaxError ? 'Invalid release JSON' : error.message); process.exitCode = 1; }
}

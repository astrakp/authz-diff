import json, subprocess, sys, os


def test_dry_run(tmp_path):
    roles = tmp_path/"roles.json"
    spec = tmp_path/"spec.json"
    roles.write_text('{"roles":[{"name":"anon","token":null},{"name":"user","token":"t","vars":{"id":"2"}}]}')
    spec.write_text('{"endpoints":[{"method":"GET","path":"/users/{id}"}]}')
    r = subprocess.run([sys.executable, "-m", "authz_diff", "--base-url", "http://example.com",
                        "--spec", str(spec), "--roles", str(roles), "--dry-run"],
                       capture_output=True, text=True)
    assert r.returncode == 0
    assert "dry-run" in r.stdout
    assert "/users/2" in r.stdout


def test_fail_on_high(tmp_path):
    # use built-in module via run_scan-like behavior through a tiny harness: just ensure flag is accepted
    roles = tmp_path/"roles.json"
    spec = tmp_path/"spec.json"
    roles.write_text('{"roles":[{"name":"anon","token":null}]}')
    spec.write_text('{"endpoints":[]}')
    r = subprocess.run([sys.executable, "-m", "authz_diff", "--base-url", "http://example.com",
                        "--spec", str(spec), "--roles", str(roles), "--fail-on", "high"],
                       capture_output=True, text=True)
    # no endpoints -> exit 2
    assert r.returncode == 2

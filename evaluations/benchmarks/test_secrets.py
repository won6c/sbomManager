"""Secret scanner. Every token below is assembled at run time from harmless pieces, so this file
holds no string that a secret scanner (or GitHub push protection) would take for a real secret."""
import random
import string

from devsecops.secrets import scan_dir, scan_text, sarif

R = random.Random(7)


def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(R.choice(alphabet) for _ in range(n))


def tok(prefix, n, **kw):
    return "".join(prefix) + rnd(n, **kw)


AWS_ID = tok(["AK", "IA"], 16, alphabet=string.ascii_uppercase + string.digits)
GH = tok(["gh", "p_"], 36)
SLACK = tok(["xo", "xb-"], 24)
GOOGLE = tok(["AI", "za"], 35)
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + rnd(64) + "\n-----END " + "RSA PRIVATE KEY-----"


def rules(text):
    return sorted(f.rule for f in scan_text(text, "/f"))


def test_known_formats():
    text = f"a = '{AWS_ID}'\ntoken: {GH}\nslack={SLACK}\nkey = \"{GOOGLE}\"\n{PEM}\n"
    assert rules(text) == ["aws-access-key-id", "github-token", "google-api-key", "private-key", "slack-token"]


def test_generic_needs_entropy_and_no_placeholder():
    strong = rnd(24, string.ascii_letters + string.digits + "!@#")
    assert rules(f'db_password = "{strong}"') == ["generic-secret-assignment"]
    assert rules('db_password = "aaaaaaaaaaaaaaaa"') == []                 # low entropy
    assert rules('api_key = "your-api-key-goes-here-1234"') == []         # placeholder
    assert rules('password = "${DB_PASSWORD_FROM_ENV}"') == []             # template


def test_output_never_contains_the_secret(tmp_path):
    (tmp_path / "cfg.yml").write_text(f"github: {GH}\n")
    res = scan_dir(str(tmp_path))
    blob = repr(res) + repr(sarif(res))
    assert GH not in blob and res["findings"][0]["preview"] == GH[:4] + "…"
    assert res["findings"][0]["line"] == 1 and res["findings"][0]["path"] == "/cfg.yml"


def test_allowlist_binary_and_skip_dirs(tmp_path):
    (tmp_path / "a.txt").write_text(f"x={AWS_ID}\n")
    (tmp_path / "fixture.txt").write_text(f"x={GH}\n")
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01" + AWS_ID.encode())
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text(f"x={GH}\n")
    res = scan_dir(str(tmp_path), {"paths": [{"glob": "/fixture.txt", "reason": "test data"}]})
    assert [f["path"] for f in res["findings"]] == ["/a.txt"] and res["allowlisted"] == 1
    fp = res["findings"][0]["fingerprint"]
    assert scan_dir(str(tmp_path), {"paths": ["/fixture.txt"], "fingerprints": [fp]})["findings"] == []


def test_pem_header_quoted_in_code_is_not_a_key():
    code = 'if b"-----BEGIN ' + 'PRIVATE KEY-----" in data:\n    end = data.index(b"-----END ")\n' * 3
    assert rules(code) == []
    short = "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----"
    assert rules(short) == []                       # body too short to be a key
    enc = ("-----BEGIN " + "RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\n"
           + rnd(64) + "\n" + rnd(30) + "\n-----END " + "RSA PRIVATE KEY-----")
    assert rules(enc) == ["private-key"]

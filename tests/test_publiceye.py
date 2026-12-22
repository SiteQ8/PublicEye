"""A small site on this machine stands in for the target. Nothing else is asked."""

import http.server
import re
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import publiceye  # noqa: E402


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/slow':
            time.sleep(2)
        self.send_response(403 if self.path == '/' else 200)
        self.end_headers()
        self.wfile.write(b'<script src="/jquery.js"></script>')

    def version_string(self):
        return 'nginx'

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f'127.0.0.1:{server.server_port}'
    server.shutdown()


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    monkeypatch.setitem(publiceye.CONFIG, 'verbose', False)
    monkeypatch.setitem(publiceye.CONFIG, 'timeout', 5)


def test_one_version_everywhere(capsys, monkeypatch):
    released = re.search(r'(?m)^## (\d+\.\d+\.\d+)', (ROOT / 'CHANGELOG.md').read_text(encoding='utf-8')).group(1)
    assert publiceye.VERSION == released
    assert f'/{released} ' in publiceye.CONFIG['user_agent']
    monkeypatch.setattr('sys.argv', ['publiceye.py', '--version'])
    with pytest.raises(SystemExit):
        publiceye.main()
    assert capsys.readouterr().out.strip() == f'PublicEye {released}'


def test_verbose_shows_what_was_asked(site, capsys, monkeypatch):
    publiceye.safe_request(f'http://{site}/page')
    assert capsys.readouterr().out == ''
    monkeypatch.setitem(publiceye.CONFIG, 'verbose', True)
    publiceye.safe_request(f'http://{site}/page')
    assert f'GET http://{site}/page: 200, 34 bytes' in capsys.readouterr().out
    assert publiceye.safe_request('http://127.0.0.1:1/') is None
    assert 'GET http://127.0.0.1:1/: ConnectionError' in capsys.readouterr().out


def test_verbose_shows_a_name_without_records(capsys, monkeypatch):
    dns = pytest.importorskip('dns.resolver')

    def nothing(*args):
        raise dns.NXDOMAIN()

    monkeypatch.setattr(dns, 'resolve', nothing)
    monkeypatch.setitem(publiceye.CONFIG, 'verbose', True)
    publiceye.EmailIntel.run('nobody.example')
    out = capsys.readouterr().out
    assert 'DNS MX nobody.example: NXDOMAIN' in out and 'DNS TXT _dmarc.nobody.example: NXDOMAIN' in out


def test_silent_dns_is_not_a_missing_record(monkeypatch):
    dns = pytest.importorskip('dns.resolver')

    def silent(*args):
        raise OSError('no answer')

    monkeypatch.setattr(dns, 'resolve', silent)
    assert publiceye.EmailIntel.run('example.com')['findings']['dmarc'] == 'DNS did not answer'


def test_the_html_report_is_in_words(tmp_path):
    page = tmp_path / 'report.html'
    found = {'mx_records': [(10, 'mail.example.com')], 'dmarc': None, 'dkim_selectors': []}
    publiceye.Reporter._write_html({'target': 'example.com', 'modules': [{'module': 'email_intel', 'findings': found}]}, page)
    text = page.read_text(encoding='utf-8')
    assert '<h2>Mail</h2>' in text and '10, mail.example.com' in text and 'None found' in text
    assert 'email_intel' not in text and 'null' not in text


def test_the_timeout_holds_for_web_requests(site, monkeypatch):
    monkeypatch.setitem(publiceye.CONFIG, 'timeout', 0.3)
    assert publiceye.safe_request(f'http://{site}/slow') is None


def test_a_site_that_refuses_has_answered(site):
    found = publiceye.TechFingerprint.run(site)['findings']
    assert found['server'] == 'nginx'
    assert {'Nginx', 'jQuery'} <= set(found['technologies'])


def test_the_command_line_with_verbose(site, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(publiceye, 'OUTPUT_DIR', tmp_path)
    monkeypatch.setattr('sys.argv', ['publiceye.py', '-t', site, '-m', 'tech', '-v'])
    publiceye.main()
    assert f'GET http://{site}: 403' in capsys.readouterr().out
    assert publiceye.VERSION in next(tmp_path.glob('*.json')).read_text()

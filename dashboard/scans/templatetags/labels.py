"""Korean labels for the fixed words in the results. An unknown word is shown as it is."""
from django import template

register = template.Library()
LABELS = {
    "block": "차단", "warn": "경고", "ignored": "예외 처리",
    "built-from": "이걸로 만들어짐", "contains": "이게 들어 있음",
    "static-linked": "파일 안에서 발견", "artifact-only": "배포물에만 있음", "source-only": "소스에만 있음",
    "version-mismatch": "버전이 다름", "unresolved": "비교할 수 없음",
    "no-proposal": "후보가 없음", "not-corroborated": "후보는 있었지만 확인되지 않음", "no-strings": "읽을 문자열이 없음",
    "unmapped": "후보가 Debian 소스와 연결되지 않음", "go-needs-source": "Go 파일이라 소스가 필요함",
    "binsbom-presence": "파일 내용으로 찾음", "build-record": "빌드 기록",
}


@register.filter
def label(value):
    return "–" if value in (None, "") else LABELS.get(value, value)


@register.filter
def safe_link(value):
    """Only a web address may become a link: the value comes from a scan result."""
    return isinstance(value, str) and value.startswith("https://")


@register.filter
def percent(value):
    try:
        return f"{100 * float(value):.1f}%"
    except (TypeError, ValueError):
        return "–"

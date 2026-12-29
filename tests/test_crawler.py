from conftest import FakeClient

from redscan.core.crawler import Crawler, extract_forms, extract_links
from redscan.core.target import Scope

HTML = """
<html><body>
  <a href="/products?id=1">p</a>
  <a href="https://other.com/x">external</a>
  <a href="mailto:a@b.c">mail</a>
  <form action="/login" method="post">
    <input name="username"><input name="password" type="password">
    <input type="submit" value="go">
  </form>
</body></html>
"""


def test_extract_links():
    links = extract_links("https://target.test/", HTML)
    assert "https://target.test/products?id=1" in links
    assert "https://other.com/x" in links
    assert all("mailto" not in link for link in links)


def test_extract_forms():
    forms = extract_forms("https://target.test/", HTML)
    assert len(forms) == 1
    f = forms[0]
    assert f.method == "POST"
    assert f.action == "https://target.test/login"
    assert set(f.fields) == {"username", "password"}  # submit button excluded


async def test_seed_from_robots_and_sitemap():
    def handler(method, url, params, data, headers):
        if url.endswith("/robots.txt"):
            return {
                "status": 200,
                "text": (
                    "User-agent: *\n"
                    "Disallow: /admin/\n"
                    "Disallow: /secret/page\n"
                    "Sitemap: https://target.test/sitemap.xml\n"
                ),
            }
        if url.endswith("/sitemap.xml"):
            return {
                "status": 200,
                "text": (
                    "<urlset><url><loc>https://target.test/products?id=1</loc></url>"
                    "<url><loc>https://other.com/out</loc></url></urlset>"
                ),
            }
        return {"status": 404, "text": "nope"}

    crawler = Crawler(FakeClient(handler), Scope.from_seed("https://target.test/"))
    seeds = await crawler._seed_from_robots_sitemap(["https://target.test/"])
    assert "https://target.test/admin/" in seeds
    assert "https://target.test/secret/page" in seeds
    assert "https://target.test/products?id=1" in seeds
    # Out-of-scope sitemap entries are dropped.
    assert all("other.com" not in s for s in seeds)

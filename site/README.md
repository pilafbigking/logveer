# Logveer project page (`site/`)

A self-contained static page (`site/index.html`, no external scripts, fonts or CDNs)
introducing Logveer as an open-source project, switchable between English, 中文 and
日本語. It links to the GitHub repository, the quick start and the releases.

The benchmark numbers on the page come from `bench/README.md` ("真实大模型 A/B" and
"CiDiff"); update both together.

Preview locally:

```bash
python3 -m http.server -d site 8080   # then open http://localhost:8080
```

Not deployed. Any static host works (e.g. Cloudflare Pages or GitHub Pages with `site`
as the output directory). The repository is private at the moment, so the GitHub links
only work for people with access until it is made public.

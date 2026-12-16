# blog.alialmaamouri.com

Personal blog built with [Astro](https://astro.build) and deployed to GitHub Pages.

## Commands

Requires Node.js 22.23.4 or newer.

| Command           | What it does                                   |
| ----------------- | ---------------------------------------------- |
| `npm install`     | Install dependencies (first time only)         |
| `npm run dev`     | Local preview at http://localhost:4321          |
| `npm run build`   | Build the site into `dist/`                    |
| `npm run preview` | Serve the built `dist/` folder locally         |

## Writing a post

Add a file to `src/content/blog/`. The file name becomes the URL:
`wazuh-custom-detections.md` → `blog.alialmaamouri.com/wazuh-custom-detections/`.

~~~md
---
title: My new post
description: One sentence shown on the home page and in search results.
date: 2026-12-07
tags: [Detection Engineering, Wazuh]   # first tag is the category label
draft: true                            # optional: hides it from the live site
---

Write in Markdown here. Code blocks get syntax highlighting:

```xml
<rule id="100200" level="6">...</rule>
```
~~~

Use `.mdx` instead of `.md` when you want the embed components:

```mdx
import YouTube from '../../components/YouTube.astro';
import RepoLink from '../../components/RepoLink.astro';

<YouTube id="t6PmxqohdAE" title="Demo" />
<RepoLink repo="alialm05/PrivacyGuard" />
```

Images and videos go in `public/` and are referenced from the site root, e.g. `/videos/my-radar.mp4`.

## Deploying

Every push to `main` runs `.github/workflows/deploy.yml`, which builds the site and publishes it to GitHub Pages.
`public/CNAME` sets the custom domain.

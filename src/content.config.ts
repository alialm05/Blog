import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const blog = defineCollection({
  loader: glob({ base: './src/content/blog', pattern: '**/*.{md,mdx}' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    date: z.coerce.date(),
    updated: z.coerce.date().optional(),
    // First tag is shown as the post's category.
    tags: z.array(z.string()).default([]),
    // Optional banner shown under the title, e.g. /icons/logo.webp
    cover: z.string().optional(),
    coverAlt: z.string().default(''),
    // Optional link-preview image (1200x630 PNG/JPG works everywhere).
    // Falls back to `cover` when not set.
    ogImage: z.string().optional(),
    // Set to true to hide a post from the site while you work on it.
    draft: z.boolean().default(false),
  }),
});

export const collections = { blog };

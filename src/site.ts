import { getCollection, type CollectionEntry } from 'astro:content';

export const SITE = {
  title: 'Ali Almaamouri — Blog',
  name: 'Ali Almaamouri',
  description:
    'Notes on detection engineering, security tooling and the projects I build.',
  portfolio: 'https://alialmaamouri.com',
  github: 'https://github.com/alialm05',
  linkedin: 'https://www.linkedin.com/in/ali-almaamouri/',
};

export type Post = CollectionEntry<'blog'>;

/** Published posts, newest first. Drafts show up only in `npm run dev`. */
export async function getPosts(): Promise<Post[]> {
  const posts = await getCollection(
    'blog',
    ({ data }) => import.meta.env.DEV || !data.draft,
  );
  return posts.sort((a, b) => b.data.date.valueOf() - a.data.date.valueOf());
}

export function slugifyTag(tag: string) {
  return tag.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '');
}

export function formatDate(date: Date) {
  return date.toLocaleDateString('en-CA', {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    timeZone: 'UTC',
  });
}

export function readingTime(body = '') {
  const words = body.replace(/```[\s\S]*?```/g, ' ').split(/\s+/).filter(Boolean).length;
  const codeLines = (body.match(/```[\s\S]*?```/g) ?? []).join('\n').split('\n').length;
  // ~220 wpm for prose, plus a little time for skimming code.
  return Math.max(1, Math.round(words / 220 + codeLines / 60));
}

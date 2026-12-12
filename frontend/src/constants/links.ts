/**
 * Shared external link targets. Single source of truth so the GitHub URL
 * is identical in the header `ActionIcon`, the login footer, and any
 * future surface (CHANGELOG link in About modal, etc.).
 */
export const GITHUB_URL = "https://github.com/kruchenburger/another-s3-manager";

/** The documentation site (mkdocs, directory URLs: a page is `<site>/<slug>/`). */
export const DOCS_URL = "https://kruchenburger.github.io/another-s3-manager/";
export const docsPage = (slug: string): string => `${DOCS_URL}${slug}/`;

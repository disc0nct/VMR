"use client";

import { memo, type ReactNode } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkBreaks from "remark-breaks";
import remarkGfm from "remark-gfm";

/**
 * Assistant answers are model text, so this renderer is deliberately a React
 * element tree, never HTML: react-markdown does not parse raw HTML and the
 * image renderer never emits an <img>, which would otherwise let a model make
 * the console fetch a third-party URL. Links are allow-listed to relative,
 * HTTP(S), and mailto targets; anything else renders as plain text.
 */
function safeHref(href: string | undefined): string | null {
  if (typeof href !== "string") return null;
  const value = href.trim();
  if (!value) return null;
  if (value.startsWith("/") && !value.startsWith("//")) return value;
  if (/^https?:\/\//i.test(value)) return value;
  if (/^mailto:/i.test(value)) return value;
  return null;
}

function MarkdownAnchor({ href, children }: { href?: string; children?: ReactNode }) {
  const safe = safeHref(href);
  if (!safe) return <span>{children}</span>;
  if (safe.startsWith("/")) {
    return <a href={safe} className="text-accent underline decoration-current/40 underline-offset-2 hover:decoration-current">{children}</a>;
  }
  return (
    <a href={safe} target="_blank" rel="noopener noreferrer" className="text-accent underline decoration-current/40 underline-offset-2 hover:decoration-current">
      {children}
    </a>
  );
}

const markdownComponents: Components = {
  p: ({ children }) => <p className="my-1.5 break-words first:mt-0 last:mb-0">{children}</p>,
  a: ({ href, children }) => <MarkdownAnchor href={href}>{children}</MarkdownAnchor>,
  img: ({ alt }) => (
    <span className="rounded bg-[var(--bg-code)] px-1 py-0.5 text-2xs text-text-muted">
      {alt ? `[image: ${alt}]` : "[image]"}
    </span>
  ),
  h1: ({ children }) => <h1 className="mb-1 mt-3 text-base font-semibold first:mt-0">{children}</h1>,
  h2: ({ children }) => <h2 className="mb-1 mt-3 text-sm font-semibold first:mt-0">{children}</h2>,
  h3: ({ children }) => <h3 className="mb-1 mt-2 text-sm font-semibold first:mt-0">{children}</h3>,
  h4: ({ children }) => <h4 className="mb-1 mt-2 text-xs font-semibold uppercase tracking-wide first:mt-0">{children}</h4>,
  h5: ({ children }) => <h5 className="mb-1 mt-2 text-xs font-semibold first:mt-0">{children}</h5>,
  h6: ({ children }) => <h6 className="mb-1 mt-2 text-xs font-semibold text-text-muted first:mt-0">{children}</h6>,
  ul: ({ children }) => <ul className="my-1.5 list-disc space-y-0.5 pl-5">{children}</ul>,
  ol: ({ children }) => <ol className="my-1.5 list-decimal space-y-0.5 pl-5">{children}</ol>,
  li: ({ className, children }) => (
    <li className={`break-words ${className?.includes("task-list-item") ? "list-none" : ""}`}>{children}</li>
  ),
  blockquote: ({ children }) => (
    <blockquote className="my-2 border-l-2 border-[var(--border-default)] pl-3 text-text-secondary">{children}</blockquote>
  ),
  pre: ({ children }) => (
    <pre className="my-2 overflow-x-auto rounded-md border border-[var(--border-default)] bg-[var(--bg-code)] p-3 text-xs leading-relaxed [&>code]:bg-transparent [&>code]:p-0">
      {children}
    </pre>
  ),
  code: ({ children }) => (
    <code className="rounded bg-[var(--bg-code)] px-1 py-0.5 font-mono text-[0.9em]">{children}</code>
  ),
  table: ({ children }) => (
    <div className="my-2 overflow-x-auto">
      <table className="w-full border-collapse text-xs">{children}</table>
    </div>
  ),
  th: ({ children }) => (
    <th className="border border-[var(--border-default)] bg-[var(--bg-code)] px-2 py-1 text-left font-medium">{children}</th>
  ),
  td: ({ children }) => <td className="border border-[var(--border-default)] px-2 py-1 align-top">{children}</td>,
  hr: () => <hr className="my-3 border-[var(--border-default)]" />,
  strong: ({ children }) => <strong className="font-semibold text-text-primary">{children}</strong>,
  em: ({ children }) => <em className="italic">{children}</em>,
  del: ({ children }) => <del className="line-through">{children}</del>,
  input: ({ checked }) => (
    <span aria-hidden="true" className="mr-1 font-mono text-2xs text-text-muted">{checked ? "[x]" : "[ ]"}</span>
  ),
};

export const AiMarkdown = memo(function AiMarkdown({ children }: { children: string }) {
  return (
    <div data-ai-markdown="answer" className="min-w-0 break-words text-sm leading-relaxed text-text-primary">
      <ReactMarkdown remarkPlugins={[remarkGfm, remarkBreaks]} components={markdownComponents}>
        {children}
      </ReactMarkdown>
    </div>
  );
});

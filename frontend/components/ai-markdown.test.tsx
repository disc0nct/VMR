import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { AiMarkdown } from "./ai-markdown";

function render(text: string): string {
  return renderToStaticMarkup(<AiMarkdown>{text}</AiMarkdown>);
}

describe("AI answer Markdown", () => {
  it("renders the Markdown an AI answer commonly uses", () => {
    const html = render([
      "## Summary",
      "",
      "**bold** and *italic* with `inline` code.",
      "",
      "- one",
      "- two",
      "",
      "1. first",
      "2. second",
      "",
      "| A | B |",
      "| - | - |",
      "| 1 | 2 |",
      "",
      "> quoted",
      "",
      "```bash",
      "npm test",
      "```",
    ].join("\n"));

    expect(html).toContain('data-ai-markdown="answer"');
    expect(html).toMatch(/<h2[^>]*>Summary<\/h2>/);
    expect(html).toMatch(/<strong[^>]*>bold<\/strong>/);
    expect(html).toMatch(/<em[^>]*>italic<\/em>/);
    expect(html).toMatch(/<code[^>]*>inline<\/code>/);
    expect(html).toMatch(/<ul[^>]*>/);
    expect(html).toMatch(/<ol[^>]*>/);
    expect(html).toMatch(/<table[^>]*>/);
    expect(html).toMatch(/<th[^>]*>A<\/th>/);
    expect(html).toMatch(/<blockquote[^>]*>/);
    expect(html).toContain('<pre class="');
    expect(html).toContain("npm test");
  });

  it("keeps a single newline as a visible line break", () => {
    const html = render("line one\nline two");
    expect(html).toMatch(/line one<br\/>\s*line two/);
  });

  it("opens external links in a new tab and keeps internal links in the console", () => {
    const html = render("[internal](/findings?q=CVE-2026-9999)\n\n[external](https://example.com/docs)");
    expect(html).toContain('<a href="/findings?q=CVE-2026-9999"');
    expect(html).toMatch(/<a href="https:\/\/example\.com\/docs" target="_blank" rel="noopener noreferrer"/);
  });

  it("never emits raw HTML, images, scripts, or unsafe link protocols", () => {
    const html = render([
      '<img src=x onerror=alert(1)>',
      "",
      "![tracker](https://tracker.example/pixel.png)",
      "",
      "[bad](javascript:alert(1))",
      "",
      "<script>alert(1)</script>",
    ].join("\n"));

    expect(html).toContain("&lt;img");
    expect(html).toContain("&lt;script");
    expect(html).toContain("[image: tracker]");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("tracker.example");
    expect(html).not.toContain('href=""');
  });
});

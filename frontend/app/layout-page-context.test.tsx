import { describe, expect, it } from "vitest";
import { childrenOf, createHookHost, findNode } from "../lib/hook-host";
import { AuthProvider } from "../components/auth";
import { AiAssistant } from "../components/ai-assistant";
import { PageContextProvider } from "../components/page-context";
import RootLayout from "./layout";

describe("RootLayout page-context composition", () => {
  it("mounts one persistent PageContextProvider inside AuthProvider around every page", () => {
    const page = <main>Page content</main>;
    const host = createHookHost(RootLayout, { children: page });
    host.render();

    const auth = findNode(host.tree(), (element) => element.type === AuthProvider);
    expect(auth, "AuthProvider must remain the authentication ancestor").not.toBeNull();
    const provider = findNode(auth, (element) => element.type === PageContextProvider);
    expect(provider, "PageContextProvider must be mounted inside AuthProvider").not.toBeNull();
    expect(childrenOf(provider)).toContain(page);
    host.unmount();
  });

  it("mounts one persistent assistant beside the page inside the same auth/context ancestors", () => {
    const page = <main>Page content</main>;
    const host = createHookHost(RootLayout, { children: page });
    host.render();

    const auth = findNode(host.tree(), (element) => element.type === AuthProvider);
    const provider = findNode(auth, (element) => element.type === PageContextProvider);
    const assistants = childrenOf(provider).filter((element) => (element as { type?: unknown } | null)?.type === AiAssistant);
    expect(assistants).toHaveLength(1);
    expect(childrenOf(provider)).toContain(page);
    host.unmount();
  });
});

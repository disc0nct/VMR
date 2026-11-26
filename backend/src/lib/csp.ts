/**
 * CSP directives for Helmet — air-gapped, no external CDNs. The console
 * self-hosts its fonts (frontend/public/fonts), so the API no longer allows a
 * remote style/font host either: an allow-list entry for a CDN nobody needs is
 * exactly the kind of thing a later `<link>` slips through.
 */
export const cspDirectives = {
  defaultSrc: ["'self'"] as string[],
  styleSrc: ["'self'"] as string[],
  fontSrc: ["'self'"] as string[],
  scriptSrc: ["'self'"] as string[],
  imgSrc: ["'self'", 'data:', 'blob:'] as string[],
  connectSrc: ["'self'"] as string[],
  objectSrc: ["'none'"] as string[],
  baseUri: ["'self'"] as string[],
  frameAncestors: ["'none'"] as string[],
};

export function getCspConfig() {
  return {
    directives: {
      defaultSrc: cspDirectives.defaultSrc,
      styleSrc: cspDirectives.styleSrc,
      fontSrc: cspDirectives.fontSrc,
      scriptSrc: cspDirectives.scriptSrc,
      imgSrc: cspDirectives.imgSrc,
      connectSrc: cspDirectives.connectSrc,
      objectSrc: cspDirectives.objectSrc,
      baseUri: cspDirectives.baseUri,
      frameAncestors: cspDirectives.frameAncestors,
    },
  };
}

export default cspDirectives;

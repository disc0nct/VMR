/**
 * CSP directives for Helmet — air-gapped, no external CDNs except fonts (optional)
 * Default-src 'self' per F09; styleSrc allows fonts.googleapis for Space Grotesk/Inter/JetBrains Mono
 */
export const cspDirectives = {
  defaultSrc: ["'self'"] as string[],
  styleSrc: ["'self'", 'https://fonts.googleapis.com'] as string[],
  fontSrc: ["'self'", 'https://fonts.gstatic.com'] as string[],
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

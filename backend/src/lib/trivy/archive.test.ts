import { describe, it, expect } from 'vitest';
import { extractZip } from './archive.js';
import type { TrivyExecFile } from './child-process.js';

interface Call { file: string; args: string[]; opts: any }

describe('E. extraction helper passes paths out of band', () => {
  it('never interpolates the archive path into the PowerShell command text', async () => {
    const calls: Call[] = [];
    const fake: TrivyExecFile = (file, args, o, cb) => { calls.push({ file, args: (args || []).map(String), opts: o }); setImmediate(() => cb(null, '', '')); return undefined; };
    const archive = "C:\\mirror's dir\\a.zip";
    const dest = 'C:\\mirror dir\\out';
    await extractZip(fake, archive, dest, 'win32');
    expect(calls).toHaveLength(1);
    const argv = calls[0].args;
    expect(argv[3]).toContain('Expand-Archive');
    expect(argv[3]).toContain('-LiteralPath');
    expect(argv[3]).toContain('$env:VMR_TRIVY_ARCHIVE');
    expect(argv[3]).toContain('$env:VMR_TRIVY_DEST');
    expect(argv[3]).not.toContain('mirror');
    expect(argv.join(' ')).not.toContain(archive);
    expect(argv.join(' ')).not.toContain(dest);
    expect(calls[0].opts?.env?.VMR_TRIVY_ARCHIVE).toBe(archive);
    expect(calls[0].opts?.env?.VMR_TRIVY_DEST).toBe(dest);
    await extractZip(fake, '/mirror/a.zip', '/mirror/out', 'linux');
    expect(calls[calls.length - 1].file).toBe('unzip');
    expect(calls[calls.length - 1].args).toContain('/mirror/a.zip');
  });
});

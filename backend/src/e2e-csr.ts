// E2E helper: generate a real PKCS#10 CSR via node-forge (same crypto path as server-side verification)
import forge from 'node-forge';
export function makeTestCsr(cn = 'E2E-HOST-01') {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = keys.publicKey;
  csr.setSubject([{ name: 'commonName', value: cn }, { shortName: 'O', value: 'VMR' }, { shortName: 'OU', value: 'device' }]);
  csr.sign(keys.privateKey as any, forge.sha256.create());
  return { csrPem: forge.pki.certificationRequestToPem(csr), privateKeyPem: forge.pki.privateKeyToPem(keys.privateKey) };
}
if (process.argv[1] && process.argv[1].endsWith('e2e-csr.ts')) {
  const { csrPem } = makeTestCsr(process.argv[2] || 'E2E-HOST-01');
  console.log(csrPem.replace(/\r?\n/g, '\\n'));
}

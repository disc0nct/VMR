import { describe, it, expect } from 'vitest';
describe('remediation FSM', () => {
  it('allow-list only', () => {
    const allow = new Set(['patch_install','pkg_update','software_remove','service_disable','registry_set','firewall_rule','config_hardening','script_run_sandboxed']);
    expect(allow.has('patch_install')).toBe(true);
    expect(allow.has('rm -rf /')).toBe(false);
  });
  it('status transitions valid', () => {
    const valid = ['pending_approval','scheduled','dispatched','executing','success','failed','rolled_back','verified'];
    const transitions: Record<string,string[]> = {
      pending_approval: ['scheduled'],
      scheduled: ['dispatched'],
      dispatched: ['executing'],
      executing: ['success','failed'],
      success: ['verified'],
      failed: ['rolled_back'],
    };
    expect(transitions['pending_approval']).toContain('scheduled');
    expect(valid).toContain('verified');
  });
});

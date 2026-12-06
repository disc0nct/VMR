import { describe, expect, it } from 'vitest';
import { PROVIDER_PRESETS, getProviderPreset, isProviderId } from './providers.js';
import type { ProviderId } from './types.js';

const EXPECTED_IDS: ProviderId[] = [
  'openai',
  'anthropic',
  'gemini',
  'ollama',
  'vllm',
  'lmstudio',
  'openrouter',
  'nvidia',
  'opencode-go',
  'opencode-console',
  'custom',
];

describe('AI provider catalog', () => {
  it('contains each supported provider exactly once', () => {
    expect(PROVIDER_PRESETS.map((preset) => preset.id)).toEqual(EXPECTED_IDS);
    expect(new Set(PROVIDER_PRESETS.map((preset) => preset.id)).size).toBe(EXPECTED_IDS.length);

    for (const id of EXPECTED_IDS) {
      expect(isProviderId(id), `${id} must be recognised as a provider id`).toBe(true);
      expect(getProviderPreset(id).id).toBe(id);
    }
    expect(isProviderId('not-a-provider')).toBe(false);
  });

  it('uses the required wire profile for every provider', () => {
    const profiles = Object.fromEntries(PROVIDER_PRESETS.map((preset) => [preset.id, preset.requestProfile]));
    expect(profiles).toEqual({
      openai: 'openai',
      anthropic: 'anthropic',
      gemini: 'openai-compatible',
      ollama: 'openai-compatible',
      vllm: 'openai-compatible',
      lmstudio: 'openai-compatible',
      openrouter: 'openai-compatible',
      nvidia: 'openai-compatible',
      'opencode-go': 'openai-compatible',
      'opencode-console': 'openai-compatible',
      custom: 'openai-compatible',
    });
  });

  it('pins the exact default endpoints and network modes', () => {
    expect(PROVIDER_PRESETS.slice(0, 10)).toEqual([
      expect.objectContaining({ id: 'openai', label: 'OpenAI', defaultBaseUrl: 'https://api.openai.com/v1', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'anthropic', label: 'Anthropic', defaultBaseUrl: 'https://api.anthropic.com/v1', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'gemini', label: 'Gemini', defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'ollama', label: 'Ollama', defaultBaseUrl: 'http://127.0.0.1:11434/v1', networkMode: 'local' }),
      expect.objectContaining({ id: 'vllm', label: 'vLLM', defaultBaseUrl: 'http://127.0.0.1:8000/v1', networkMode: 'local' }),
      expect.objectContaining({ id: 'lmstudio', label: 'LM Studio', defaultBaseUrl: 'http://127.0.0.1:1234/v1', networkMode: 'local' }),
      expect.objectContaining({ id: 'openrouter', label: 'OpenRouter', defaultBaseUrl: 'https://openrouter.ai/api/v1', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'nvidia', label: 'NVIDIA NIM', defaultBaseUrl: 'https://integrate.api.nvidia.com/v1', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'opencode-go', label: 'OpenCode Go', defaultBaseUrl: 'https://opencode.ai/inference/go/openai/v1', networkMode: 'cloud' }),
      expect.objectContaining({ id: 'opencode-console', label: 'OpenCode Console', defaultBaseUrl: 'https://opencode.ai/inference/openai/v1', networkMode: 'cloud' }),
    ]);
    expect(getProviderPreset('custom')).toMatchObject({ id: 'custom', label: 'Custom', requestProfile: 'openai-compatible' });
    expect(getProviderPreset('custom').defaultBaseUrl).toBeUndefined();
    expect(getProviderPreset('custom').networkMode).toBeUndefined();
  });

  it('declares the model-list protocol and custom fallback for every provider', () => {
    expect(getProviderPreset('openai')).toMatchObject({ modelListFormat: 'openai-compatible' });
    expect(getProviderPreset('nvidia')).toMatchObject({ modelListFormat: 'openai-compatible' });
    expect(getProviderPreset('anthropic')).toMatchObject({ modelListFormat: 'anthropic' });
    expect(getProviderPreset('custom')).toMatchObject({ modelListFormat: 'custom' });
  });

  it('advertises usage only for OpenAI-shaped streaming protocols', () => {
    expect(getProviderPreset('openai').includeUsage).toBe(true);
    expect(getProviderPreset('ollama').includeUsage).toBe(true);
    expect(getProviderPreset('openrouter').includeUsage).toBe(true);
    expect(getProviderPreset('anthropic').includeUsage).toBe(false);
    for (const preset of PROVIDER_PRESETS) {
      expect(typeof preset.includeUsage, `${preset.id} must declare usage support`).toBe('boolean');
      expect(preset.label.trim().length, `${preset.id} must have a display label`).toBeGreaterThan(0);
    }
  });
});

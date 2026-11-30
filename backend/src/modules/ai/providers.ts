import { AiError } from './errors.js';
import type { ProviderId, ProviderPreset } from './types.js';

export const PROVIDER_PRESETS: readonly ProviderPreset[] = [
  {
    id: 'openai',
    label: 'OpenAI',
    requestProfile: 'openai',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://api.openai.com/v1',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'anthropic',
    label: 'Anthropic',
    requestProfile: 'anthropic',
    modelListFormat: 'anthropic',
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    networkMode: 'cloud',
    includeUsage: false,
  },
  {
    id: 'gemini',
    label: 'Gemini',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'ollama',
    label: 'Ollama',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'http://127.0.0.1:11434/v1',
    networkMode: 'local',
    includeUsage: true,
  },
  {
    id: 'vllm',
    label: 'vLLM',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'http://127.0.0.1:8000/v1',
    networkMode: 'local',
    includeUsage: true,
  },
  {
    id: 'lmstudio',
    label: 'LM Studio',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'http://127.0.0.1:1234/v1',
    networkMode: 'local',
    includeUsage: true,
  },
  {
    id: 'openrouter',
    label: 'OpenRouter',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'nvidia',
    label: 'NVIDIA NIM',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://integrate.api.nvidia.com/v1',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'opencode-go',
    label: 'OpenCode Go',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://opencode.ai/inference/go/openai/v1',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'opencode-console',
    label: 'OpenCode Console',
    requestProfile: 'openai-compatible',
    modelListFormat: 'openai-compatible',
    defaultBaseUrl: 'https://opencode.ai/inference/openai/v1',
    networkMode: 'cloud',
    includeUsage: true,
  },
  {
    id: 'custom',
    label: 'Custom',
    requestProfile: 'openai-compatible',
    modelListFormat: 'custom',
    includeUsage: true,
  },
];

export function isProviderId(value: unknown): value is ProviderId {
  return typeof value === 'string' && PROVIDER_PRESETS.some((preset) => preset.id === value);
}

export function getProviderPreset(id: ProviderId): ProviderPreset {
  const preset = PROVIDER_PRESETS.find((candidate) => candidate.id === id);
  if (!preset) {
    throw new AiError('AI_NOT_CONFIGURED', 'The selected AI provider is not supported.');
  }
  return preset;
}

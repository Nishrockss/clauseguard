// ESLint flat config: browser scripts (classic, no bundler) + Node test runner.
const browserGlobals = {
  window: 'readonly', document: 'readonly', navigator: 'readonly', console: 'readonly',
  DOMParser: 'readonly', NodeFilter: 'readonly', crypto: 'readonly', performance: 'readonly',
  TextEncoder: 'readonly', TextDecoder: 'readonly', Blob: 'readonly', Response: 'readonly', URL: 'readonly',
  DecompressionStream: 'readonly', fetch: 'readonly', AbortController: 'readonly',
  setTimeout: 'readonly', clearTimeout: 'readonly'
};

export default [
  {
    files: ['js/**/*.js', 'tests/**/*.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'script', globals: browserGlobals },
    rules: {
      'no-undef': 'error',
      'no-unused-vars': 'error',
      'no-var': 'error',
      'prefer-const': 'error',
      eqeqeq: ['error', 'always'],
      'no-implicit-globals': 'error',
      strict: ['error', 'function']
    }
  },
  {
    files: ['tests/**/*.mjs', 'eslint.config.js'],
    languageOptions: { ecmaVersion: 2022, sourceType: 'module', globals: { process: 'readonly', console: 'readonly', window: 'readonly' } }
  }
];

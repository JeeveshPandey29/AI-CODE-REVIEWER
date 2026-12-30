// Isolated ESLint v9/v10 Flat Config for ai-code-reviewer.
// Used with --no-config-lookup so untrusted repository ESLint configs are NEVER executed.
import pluginSecurity from 'eslint-plugin-security';

export default [
  pluginSecurity.configs.recommended,
  {
    files: ['**/*.js', '**/*.mjs', '**/*.cjs', '**/*.jsx'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
    },
  },
];

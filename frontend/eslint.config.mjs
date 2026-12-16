import nextCoreWebVitals from 'eslint-config-next/core-web-vitals';
import nextTypescript from 'eslint-config-next/typescript';

const eslintConfig = [
  {
    ignores: ['.next/**', 'out/**', 'build/**', 'coverage/**', 'next-env.d.ts'],
  },
  ...nextCoreWebVitals,
  ...nextTypescript,
  {
    files: ['**/*.{ts,tsx,mjs}'],
    rules: { 'max-depth': ['error', 4] },
  },
  {
    // The retained source parser walks sections, validations, and nested checks.
    files: ['src/lib/source-leads.ts'],
    rules: { 'max-depth': ['error', 6] },
  },
  {
    files: ['**/*.{ts,tsx}'],
    rules: {
      '@typescript-eslint/no-unused-vars': 'error',
      '@typescript-eslint/naming-convention': [
        'error',
        { selector: 'typeLike', format: ['PascalCase'] },
        { selector: 'function', format: ['camelCase', 'PascalCase'] },
      ],
    },
  },
  {
    files: ['src/{lib,components,contexts}/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              regex: '^(?:@/|(?:\\.{1,2}/)+)app(?:/|$)',
              message: 'Shared modules must not depend on Next.js routes.',
            },
          ],
        },
      ],
    },
  },
];

export default eslintConfig;

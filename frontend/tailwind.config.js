/** @type {import('tailwindcss').Config} */
const v = (name) => `var(--${name})`
const rgb = (name) => `rgb(var(--${name}-rgb) / <alpha-value>)`
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: v('bg'),
        surface: v('surface'),
        raised: v('raised'),
        sunken: v('sunken'),
        line: v('line'),
        'line-strong': v('line-strong'),
        ink: v('ink'),
        'ink-2': v('ink-2'),
        'ink-3': v('ink-3'),
        accent: rgb('accent'),
        'accent-soft': v('accent-soft'),
        'primary-bg': v('primary-bg'),
        'primary-ink': v('primary-ink'),
        critical: rgb('sev-critical'),
        high: rgb('sev-high'),
        medium: rgb('sev-medium'),
        low: rgb('sev-low'),
        ok: rgb('ok'),
        bad: rgb('bad'),
        warn: rgb('warn'),
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'Consolas', 'monospace'],
      },
      fontSize: {
        '2xs': ['10.5px', '14px'],
        xs: ['11.5px', '16px'],
        sm: ['12.5px', '18px'],
        base: ['13.5px', '20px'],
        lg: ['15px', '22px'],
        xl: ['18px', '24px'],
        '2xl': ['22px', '28px'],
        '3xl': ['28px', '34px'],
        hero: ['52px', '56px'],
      },
      borderRadius: { DEFAULT: '6px', md: '6px', lg: '8px', xl: '10px' },
      boxShadow: {
        pop: '0 12px 32px -8px rgba(0,0,0,0.45), 0 0 0 1px var(--line)',
      },
    },
  },
  plugins: [],
}

import type { GlobalThemeOverrides } from 'naive-ui'

export const lightThemeOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: '#4f46e5',
    primaryColorHover: '#6366f1',
    primaryColorPressed: '#4338ca',
    primaryColorSuppl: '#6366f1',
    infoColor: '#0ea5e9',
    infoColorHover: '#38bdf8',
    infoColorPressed: '#0284c7',
    successColor: '#10b981',
    successColorHover: '#34d399',
    successColorPressed: '#059669',
    warningColor: '#f59e0b',
    warningColorHover: '#fbbf24',
    warningColorPressed: '#d97706',
    errorColor: '#ef4444',
    errorColorHover: '#f87171',
    errorColorPressed: '#dc2626',
    borderRadius: '8px',
    borderRadiusSmall: '6px',
    bodyColor: '#f3f5fa',
    cardColor: '#ffffff',
    modalColor: '#ffffff',
    popoverColor: '#ffffff',
    tableHeaderColor: '#f8fafd',
    borderColor: 'rgba(15, 23, 42, 0.08)',
    dividerColor: 'rgba(15, 23, 42, 0.07)',
    textColorBase: '#0f172a',
    textColor1: '#0f172a',
    textColor2: '#334155',
    textColor3: '#64748b'
  },
  Card: {
    borderRadius: '14px',
    paddingSmall: '16px 18px',
    paddingMedium: '20px 22px',
    titleFontWeight: '600',
    titleFontSizeSmall: '15px',
    borderColor: 'rgba(15, 23, 42, 0.08)'
  },
  Button: {
    fontWeight: '500',
    borderRadiusSmall: '7px',
    borderRadiusMedium: '8px',
    borderRadiusLarge: '10px',
    borderRadiusTiny: '6px'
  },
  Input: {
    borderRadius: '8px'
  },
  Tag: {
    borderRadius: '6px',
    fontWeightStrong: '600'
  },
  Menu: {
    borderRadius: '9px',
    itemHeight: '35px'
  },
  Tabs: {
    tabFontWeightActive: '600',
    tabGapSmallLine: '20px',
    tabGapMediumLine: '22px',
    colorSegment: '#eef2f9',
    tabColorSegment: '#ffffff',
    tabTextColorActiveSegment: '#4f46e5',
    tabBorderRadius: '8px'
  },
  DataTable: {
    borderRadius: '10px',
    thTextColor: '#475569',
    tdColorHover: 'rgba(79, 70, 229, 0.035)'
  },
  Alert: {
    borderRadius: '10px'
  }
}

export const darkThemeOverrides: GlobalThemeOverrides = {
  common: {
    primaryColor: '#6366f1',
    primaryColorHover: '#818cf8',
    primaryColorPressed: '#4f46e5',
    primaryColorSuppl: '#818cf8',
    infoColor: '#38bdf8',
    infoColorHover: '#7dd3fc',
    infoColorPressed: '#0ea5e9',
    successColor: '#10b981',
    successColorHover: '#34d399',
    successColorPressed: '#059669',
    warningColor: '#f59e0b',
    warningColorHover: '#fbbf24',
    warningColorPressed: '#d97706',
    errorColor: '#f87171',
    errorColorHover: '#fca5a5',
    errorColorPressed: '#ef4444',
    borderRadius: '8px',
    borderRadiusSmall: '6px',
    bodyColor: '#090d16',
    cardColor: '#111726',
    modalColor: '#131b2e',
    popoverColor: '#172036',
    tableHeaderColor: '#151e31',
    borderColor: 'rgba(148, 163, 184, 0.11)',
    dividerColor: 'rgba(148, 163, 184, 0.09)',
    textColorBase: '#f1f5f9',
    textColor1: '#f1f5f9',
    textColor2: '#cbd5e1',
    textColor3: '#94a3b8'
  },
  Card: {
    borderRadius: '14px',
    paddingSmall: '16px 18px',
    paddingMedium: '20px 22px',
    titleFontWeight: '600',
    titleFontSizeSmall: '15px',
    colorEmbedded: '#161f33',
    borderColor: 'rgba(148, 163, 184, 0.11)'
  },
  Button: {
    fontWeight: '500',
    borderRadiusSmall: '7px',
    borderRadiusMedium: '8px',
    borderRadiusLarge: '10px',
    borderRadiusTiny: '6px'
  },
  Input: {
    borderRadius: '8px',
    color: '#0e1422',
    colorFocus: '#0e1422'
  },
  Tag: {
    borderRadius: '6px',
    fontWeightStrong: '600'
  },
  Menu: {
    borderRadius: '9px',
    itemHeight: '35px'
  },
  Tabs: {
    tabFontWeightActive: '600',
    tabGapSmallLine: '20px',
    tabGapMediumLine: '22px',
    colorSegment: '#0b101d',
    tabColorSegment: '#253352',
    tabTextColorActiveSegment: '#a5b4fc',
    tabBorderRadius: '8px'
  },
  DataTable: {
    borderRadius: '10px',
    tdColor: '#111726',
    thColor: '#151e31',
    thTextColor: '#94a3b8',
    tdColorHover: 'rgba(99, 102, 241, 0.08)'
  },
  Alert: {
    borderRadius: '10px'
  }
}

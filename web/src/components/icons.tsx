import type { ReactNode, SVGProps } from 'react'

// Small line icons for the app sidebar (no icon library needed). They inherit
// the current text colour and take any SVG props, e.g. className.
export type IconProps = SVGProps<SVGSVGElement>

function Icon({ children, ...props }: IconProps & { children: ReactNode }) {
  return (
    <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
      strokeLinecap="round" strokeLinejoin="round" aria-hidden {...props}>
      {children}
    </svg>
  )
}

export const IconDashboard = (p: IconProps) => (
  <Icon {...p}><rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" /><rect x="3" y="16" width="7" height="5" rx="1.5" /></Icon>
)
export const IconConsole = (p: IconProps) => (
  <Icon {...p}><polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" /></Icon>
)
export const IconImport = (p: IconProps) => (
  <Icon {...p}><path d="M12 3v12" /><polyline points="7 10 12 15 17 10" /><path d="M5 21h14" /></Icon>
)
export const IconPipelines = (p: IconProps) => (
  <Icon {...p}><circle cx="6" cy="6" r="2.5" /><circle cx="18" cy="18" r="2.5" /><path d="M8.5 6H14a4 4 0 0 1 4 4v5.5" /></Icon>
)
export const IconPersonalData = (p: IconProps) => (
  <Icon {...p}><circle cx="11" cy="8" r="3.5" /><path d="M4 20a7 7 0 0 1 10.5-6" /><circle cx="17.5" cy="17.5" r="3" /><path d="M19.7 19.7 22 22" /></Icon>
)
export const IconBlackbox = (p: IconProps) => (
  <Icon {...p}><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 9h18" /><path d="M8 13h8" /><path d="M8 16.5h5" /></Icon>
)
export const IconIntegrity = (p: IconProps) => (
  <Icon {...p}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" /><polyline points="8.5 12 11 14.5 15.5 10" /></Icon>
)
// Change requests: two branches, and one merging back into the other.
export const IconRequests = (p: IconProps) => (
  <Icon {...p}><circle cx="6.5" cy="5" r="2.5" /><circle cx="6.5" cy="19" r="2.5" /><circle cx="17.5" cy="12" r="2.5" /><path d="M6.5 7.5v9" /><path d="M9 5h3.5a2.5 2.5 0 0 1 2.5 2.5V9.5" /><polyline points="13 12.5 15 10.5 17 12.5" /></Icon>
)
export const IconPolicies = (p: IconProps) => (
  <Icon {...p}><rect x="5" y="4" width="14" height="17" rx="2" /><path d="M9 4V3h6v1" /><polyline points="9 13 11 15 15 11" /></Icon>
)
export const IconKey = (p: IconProps) => (
  <Icon {...p}><circle cx="7.5" cy="15.5" r="3.5" /><path d="M10 13l9-9" /><path d="M16 7l2 2" /><path d="M14 9l2 2" /></Icon>
)
export const IconGuide = (p: IconProps) => (
  <Icon {...p}><path d="M2 5h6a4 4 0 0 1 4 4v11a3 3 0 0 0-3-3H2z" /><path d="M22 5h-6a4 4 0 0 0-4 4v11a3 3 0 0 1 3-3h7z" /></Icon>
)
export const IconDocs = (p: IconProps) => (
  <Icon {...p}><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><polyline points="14 3 14 9 20 9" /><line x1="8" y1="13" x2="16" y2="13" /><line x1="8" y1="17" x2="13" y2="17" /></Icon>
)
export const IconExternal = (p: IconProps) => (
  <Icon {...p}><path d="M14 4h6v6" /><path d="M20 4l-9 9" /><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" /></Icon>
)
export const IconLogout = (p: IconProps) => (
  <Icon {...p}><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" /><polyline points="16 17 21 12 16 7" /><line x1="21" y1="12" x2="9" y2="12" /></Icon>
)
export const IconMenu = (p: IconProps) => (
  <Icon {...p}><line x1="4" y1="6" x2="20" y2="6" /><line x1="4" y1="12" x2="20" y2="12" /><line x1="4" y1="18" x2="20" y2="18" /></Icon>
)
export const IconClose = (p: IconProps) => (
  <Icon {...p}><line x1="6" y1="6" x2="18" y2="18" /><line x1="18" y1="6" x2="6" y2="18" /></Icon>
)
export const IconCollapse = (p: IconProps) => (
  <Icon {...p}><polyline points="11 17 6 12 11 7" /><polyline points="18 17 13 12 18 7" /></Icon>
)
export const IconExpand = (p: IconProps) => (
  <Icon {...p}><polyline points="13 17 18 12 13 7" /><polyline points="6 17 11 12 6 7" /></Icon>
)
export const IconSun = (p: IconProps) => (
  <Icon {...p}><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></Icon>
)
export const IconMoon = (p: IconProps) => (
  <Icon {...p}><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" /></Icon>
)

// The SQL console's own (the workbench restyle, Dec 2026). Same stroke and
// box as the sidebar's, so the two read as one set.
export const IconPanel = (p: IconProps) => (
  <Icon {...p}><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16" /></Icon>
)
export const IconPlay = (p: IconProps) => (
  <Icon {...p} fill="currentColor" stroke="none"><path d="M8 5.5v13a.8.8 0 0 0 1.2.7l10.4-6.5a.8.8 0 0 0 0-1.4L9.2 4.8A.8.8 0 0 0 8 5.5z" /></Icon>
)
export const IconChart = (p: IconProps) => (
  <Icon {...p}><path d="M4 20h16" /><rect x="6" y="11" width="3" height="6" rx=".5" /><rect x="11" y="6" width="3" height="11" rx=".5" /><rect x="16" y="13" width="3" height="4" rx=".5" /></Icon>
)
export const IconTable = (p: IconProps) => (
  <Icon {...p}><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 9.5h18M3 14.5h18M9 9.5V20M15 9.5V20" /></Icon>
)
export const IconView = (p: IconProps) => (
  <Icon {...p}><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></Icon>
)
export const IconSequence = (p: IconProps) => (
  <Icon {...p}><ellipse cx="12" cy="6" rx="7" ry="2.5" /><path d="M5 6v4c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6" /><path d="M5 10v4c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5v-4" /><path d="M5 14v4c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5v-4" /></Icon>
)
export const IconSchema = (p: IconProps) => (
  <Icon {...p}><path d="M12 3 3 7.5 12 12l9-4.5z" /><path d="m3 12 9 4.5 9-4.5" /><path d="m3 16.5 9 4.5 9-4.5" /></Icon>
)
export const IconExtension = (p: IconProps) => (
  <Icon {...p}><path d="M10 3.5a2 2 0 0 1 4 0V5h4a1 1 0 0 1 1 1v4h-1.5a2 2 0 0 0 0 4H19v4a1 1 0 0 1-1 1h-4v-1.5a2 2 0 0 0-4 0V19H6a1 1 0 0 1-1-1v-4h1.5a2 2 0 0 0 0-4H5V6a1 1 0 0 1 1-1h4z" /></Icon>
)
export const IconFunction = (p: IconProps) => (
  <Icon {...p}><path d="M9.5 20c-1.5 0-2-1-1.7-2.5L10 6.5C10.3 5 11 4 12.5 4" /><path d="M6.5 10h6" /><path d="m14 11 5 6M19 11l-5 6" /></Icon>
)
export const IconProcedure = (p: IconProps) => (
  <Icon {...p}><rect x="4" y="4" width="16" height="16" rx="2" /><path d="m9 9 3 3-3 3M13.5 15H16" /></Icon>
)
export const IconType = (p: IconProps) => (
  <Icon {...p}><path d="M5 7V5h14v2M12 5v14M9 19h6" /></Icon>
)
export const IconDatabase = (p: IconProps) => (
  <Icon {...p}><ellipse cx="12" cy="5.5" rx="8" ry="2.5" /><path d="M4 5.5v13c0 1.4 3.6 2.5 8 2.5s8-1.1 8-2.5v-13" /><path d="M4 12c0 1.4 3.6 2.5 8 2.5s8-1.1 8-2.5" /></Icon>
)
export const IconPlus = (p: IconProps) => (
  <Icon {...p}><path d="M12 5v14M5 12h14" /></Icon>
)
export const IconChevron = (p: IconProps) => (
  <Icon {...p}><path d="m9 6 6 6-6 6" /></Icon>
)
export const IconInfo = (p: IconProps) => (
  <Icon {...p}><circle cx="12" cy="12" r="9" /><path d="M12 11v5" /><path d="M12 7.5h.01" /></Icon>
)
export const IconMessage = (p: IconProps) => (
  <Icon {...p}><path d="M20 15a2 2 0 0 1-2 2H8l-4 4V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2z" /></Icon>
)
export const IconMaximize = (p: IconProps) => (
  <Icon {...p}><path d="M14 4h6v6M10 20H4v-6M20 4l-7 7M4 20l7-7" /></Icon>
)
export const IconMinimize = (p: IconProps) => (
  <Icon {...p}><path d="M4 14h6v6M20 10h-6V4M14 10l7-7M3 21l7-7" /></Icon>
)
export const IconRefresh = (p: IconProps) => (
  <Icon {...p}><path d="M20 11a8 8 0 1 0-2.3 5.7" /><path d="M20 4v7h-7" /></Icon>
)
export const IconCrown = (p: IconProps) => (
  <Icon {...p} fill="currentColor" stroke="none"><path d="M3 8.5 7.5 12 12 5l4.5 7L21 8.5 19 18H5z" /><rect x="5" y="19" width="14" height="2" rx="1" /></Icon>
)

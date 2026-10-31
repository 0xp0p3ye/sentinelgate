import { ChartNoAxesCombined, ClipboardCheck, type LucideIcon, ScanSearch, Settings } from "lucide-react";

export type NavBadge = "new" | "updated" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

/**
 * SentinelGate dashboard nav -- exactly the 4 sections this task's brief
 * names, replacing the template's entire demo nav (CRM/Finance/Academy/
 * Logistics/etc, the legacy v1 set, auth screens, Chat/Mail/Kanban/...).
 *
 * Scan EXECUTION configuration (target selection, budgets, LLM routing)
 * stays entirely CI-workflow-file/guardrails-policy driven
 * (docs/api-contract.md Sec3a) -- there is deliberately no nav item for it;
 * "Config" below can only display/manage the LLM vendor registry, never
 * scan parameters.
 */
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "SentinelGate",
    items: [
      {
        id: "scans",
        title: "Scans",
        url: "/dashboard/scans",
        icon: ScanSearch,
      },
      {
        id: "reviews",
        title: "Pending Reviews",
        url: "/dashboard/reviews",
        icon: ClipboardCheck,
      },
      {
        id: "analytics",
        title: "Analytics",
        url: "/dashboard/analytics",
        icon: ChartNoAxesCombined,
      },
      {
        id: "config",
        title: "Config",
        url: "/dashboard/config",
        icon: Settings,
      },
    ],
  },
];

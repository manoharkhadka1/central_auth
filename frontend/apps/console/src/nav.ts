import {
  AppWindow,
  KeyRound,
  LayoutDashboard,
  type LucideIcon,
  MonitorSmartphone,
  ScrollText,
  Settings,
  ShieldCheck,
  Users,
  UsersRound,
  Webhook,
} from "lucide-react";

export type NavKey =
  | "dashboard"
  | "users"
  | "groups"
  | "applications"
  | "roles"
  | "sessions"
  | "audit"
  | "keys"
  | "settings"
  | "webhooks";

export type NavItem = {
  key: NavKey;
  path: string;
  icon: LucideIcon;
  /** Build phase that delivers the page (0 = already live). */
  phase: number;
};

export type NavGroup = { key: "overview" | "identity" | "access" | "security" | "system"; items: NavItem[] };

/** Single source of truth for the sidebar, the router and the command palette. */
export const NAV: NavGroup[] = [
  { key: "overview", items: [{ key: "dashboard", path: "/", icon: LayoutDashboard, phase: 0 }] },
  {
    key: "identity",
    items: [
      { key: "users", path: "/users", icon: Users, phase: 6 },
      { key: "groups", path: "/groups", icon: UsersRound, phase: 5 },
    ],
  },
  {
    key: "access",
    items: [
      { key: "applications", path: "/applications", icon: AppWindow, phase: 2 },
      { key: "roles", path: "/roles", icon: ShieldCheck, phase: 5 },
    ],
  },
  {
    key: "security",
    items: [
      { key: "sessions", path: "/sessions", icon: MonitorSmartphone, phase: 6 },
      { key: "audit", path: "/audit", icon: ScrollText, phase: 6 },
      { key: "keys", path: "/keys", icon: KeyRound, phase: 2 },
    ],
  },
  {
    key: "system",
    items: [
      { key: "settings", path: "/settings", icon: Settings, phase: 6 },
      { key: "webhooks", path: "/webhooks", icon: Webhook, phase: 5 },
    ],
  },
];

export const NAV_ITEMS: NavItem[] = NAV.flatMap((g) => g.items);

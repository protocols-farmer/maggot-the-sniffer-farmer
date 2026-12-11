//src/components/shared/navLinks.ts
import {
  Home,
  User,
  BookOpen,
  MessageCircle,
  ShieldAlert,
  LucideIcon,
  User2,
} from "lucide-react";

export type NavLink = {
  href: string;
  label: string;
  icon: LucideIcon;
};

export const navLinks: NavLink[] = [
  { href: "/", label: "Home", icon: Home },
  { href: "/about", label: "About", icon: User },
  { href: "/contact", label: "Contact", icon: MessageCircle },
  { href: "/admin", label: "Admin", icon: ShieldAlert },
  { href: "/me", label: "Profile", icon: User2 },
  { href: "/ai-lab", label: "AI Lab", icon: BookOpen },
];

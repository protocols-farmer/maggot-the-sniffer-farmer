//src/components/layouts/sidebar/Sidebar.tsx
"use client";

import React, { useState } from "react";
import { usePathname } from "next/navigation";
import { useSelector } from "react-redux";
import { RootState } from "@/lib/store";
import { ChevronLeft, ChevronRight, Heart } from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";

import { navLinks } from "../../shared/navLinks";
import CornerFlourish from "@/components/shared/CornerFlourish";
import Link from "next/link";

export default function Sidebar() {
  const [isCollapsed, setIsCollapsed] = useState(false);
  const pathname = usePathname();
  const user = useSelector((state: RootState) => state.auth?.user);

  const visibleLinks = navLinks.filter((link) => {
    if (link.href === "/admin") {
      return user?.role === "super_admin";
    }
    return true;
  });

  const CollapsedLink = ({
    href,
    icon: Icon,
    label,
  }: {
    href: string;
    icon: any;
    label: string;
  }) => {
    const isActive =
      href === "/" ? pathname === "/" : pathname.startsWith(href);
    return (
      <TooltipProvider delayDuration={0}>
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              asChild
              variant="ghost"
              size="icon"
              className={cn(
                "rounded-none relative transition-all text-primary border-3 border-double",
                isActive && "bg-primary text-primary-foreground",
              )}
            >
              <Link href={href}>
                <Icon className="h-5 w-5" />
              </Link>
            </Button>
          </TooltipTrigger>
          <TooltipContent
            side="right"
            className="rounded-none border-3 border-double font-bold text-xs"
          >
            {label}
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    );
  };

  return (
    <aside
      className={cn(
        "sticky top-0 hidden lg:flex flex-col justify-between border-r-3 border-double h-screen transition-all duration-500 ease-in-out p-3 lg:p-5 shrink-0",
        isCollapsed ? "w-24 items-center" : "w-60 xl:w-72",
      )}
    >
      <Button
        variant="outline"
        size="icon"
        className="rounded-none absolute -right-4 top-1/2 -translate-y-1/2 h-7 w-7 z-50 bg-background border-3 border-double"
        onClick={() => setIsCollapsed(!isCollapsed)}
      >
        <CornerFlourish className="-top-1 -left-1 rotate-0" />
        <CornerFlourish className="-top-1 -right-1 rotate-90" />
        <CornerFlourish className="-bottom-1 -left-1 -rotate-90" />
        <CornerFlourish className="-bottom-1 -right-1 rotate-180" />

        {isCollapsed ? (
          <ChevronRight className="h-5 w-5" />
        ) : (
          <ChevronLeft className="h-5 w-5" />
        )}
      </Button>

      {/* Vertically centered navigation links */}
      <div className="relative flex flex-1 flex-col justify-center min-h-0 w-full">
        <div
          className={cn(
            "max-h-full overflow-y-auto py-4",
            "[&::-webkit-scrollbar]:w-1.5",
            "[&::-webkit-scrollbar-track]:bg-border/20",
            "[&::-webkit-scrollbar-thumb]:bg-primary",
          )}
        >
          {!isCollapsed ? (
            <nav className="flex flex-col gap-3 w-full">
              {visibleLinks.map((link) => {
                const Icon = link.icon;
                const isActive =
                  link.href === "/"
                    ? pathname === "/"
                    : pathname.startsWith(link.href);

                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    className={cn(
                      "relative border-3 border-double p-3 flex items-center gap-3 text-sm font-bold transition-all",
                      isActive
                        ? "bg-primary text-primary-foreground border-primary"
                        : "bg-background hover:bg-card hover:text-primary",
                    )}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{link.label}</span>
                  </Link>
                );
              })}
            </nav>
          ) : (
            <div className="flex flex-col items-center gap-3">
              {visibleLinks.map((link) => (
                <CollapsedLink
                  key={link.href}
                  href={link.href}
                  icon={link.icon}
                  label={link.label}
                />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Bottom support card */}
      {!isCollapsed ? (
        <div className="relative p-3 border-3 border-double flex flex-col gap-2 w-full">
          <CornerFlourish className="-top-1 -left-1 rotate-0" />
          <CornerFlourish className="-top-1 -right-1 rotate-90" />
          <CornerFlourish className="-bottom-1 -left-1 -rotate-90" />
          <CornerFlourish className="-bottom-1 -right-1 rotate-180" />

          <p className="text-xs">
            Well who would refuse a free coffee from you guys hehe any amount
            will do bro
          </p>
          <Button className="w-full rounded-none border-3 border-double">
            Donate
          </Button>
        </div>
      ) : (
        <div className="p-3 border-t-3 border-double flex flex-col items-center w-full">
          <TooltipProvider delayDuration={0}>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  className="text-primary rounded-none border-3 border-double"
                >
                  <Heart className="h-5 w-5" />
                </Button>
              </TooltipTrigger>
              <TooltipContent
                side="right"
                className="w-full rounded-none border-3 border-double font-bold text-xs"
              >
                Support
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </div>
      )}
    </aside>
  );
}

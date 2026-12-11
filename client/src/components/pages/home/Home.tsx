//src/components/pages/home/Home.tsx
"use client";

import React from "react";
import Link from "next/link";
import { useSelector } from "react-redux";
import { RootState } from "@/lib/store";
import CornerFlourish from "@/components/shared/CornerFlourish";
import { Button } from "@/components/ui/button";

const mainTools = [
  {
    title: "Git Repository Scanner",
    description:
      "Point it at any public GitHub repository. It runs Semgrep, Gitleaks, and Trivy in the background to find code flaws, hardcoded secrets (including ones deleted from recent history), risky dependencies, and misconfigurations in Docker, CI, and database rules, then explains how to fix each one in your framework.",
    href: "/ai-lab/scan/repo",
    buttonText: "Scan a Repository",
  },
  {
    title: "Web Application Scanner",
    description:
      "Give it a live website URL. A headless browser visits your pages to check security headers, cookies, client-side storage, and JavaScript bundles for exposed API keys, then looks for leaked files (.env, .git, source maps), open databases and storage buckets, weak TLS, and missing email protection.",
    href: "/ai-lab/scan/web",
    buttonText: "Scan a Website",
  },
];

const steps = [
  {
    step: "1",
    title: "Paste a link",
    text: "Drop in a public GitHub repository URL or a live website address and pick whether you want Gemini or Claude to review the results.",
  },
  {
    step: "2",
    title: "Real scanners do the heavy lifting",
    text: "Instead of asking AI to guess from scratch, actual static and web analysis tools run first and collect concrete findings with code snippets.",
  },
  {
    step: "3",
    title: "Read plain-English fixes",
    text: "The AI translates raw scanner logs into clear explanations, shows how the issue happens, and gives you copy-ready code to fix it.",
  },
];

export default function Home() {
  const { isAuthenticated } = useSelector((state: RootState) => state.auth);

  return (
    <section className="p-3 lg:p-6 min-h-screen border-3 border-double flex flex-col gap-6">
      {/* Hero Box */}
      <div className="relative border-3 border-double p-4 lg:p-6 bg-card flex flex-col gap-4">
        <CornerFlourish className="-top-1 -left-1" />
        <CornerFlourish className="-top-1 -right-1 rotate-90" />
        <CornerFlourish className="-bottom-1 -left-1 -rotate-90" />
        <CornerFlourish className="-bottom-1 -right-1 rotate-180" />

        <h1 className="bg-primary text-primary-foreground font-bold p-1 w-fit">
          Maggot the Sniffer
        </h1>

        <div className="border-l-3 border-double pl-3 flex flex-col gap-2 max-w-3xl">
          <p className="text-sm font-bold">
            Most security tools dump thousands of lines of cryptic logs that are
            exhausting to read if you just want to build and ship your project.
          </p>
          <p className="text-sm">
            This platform runs real security scanners on your GitHub
            repositories and live websites, then uses AI to explain what was
            found, why it matters, and how to fix it in plain English.
          </p>
        </div>

        <div className="flex flex-wrap gap-3 pt-2">
          <Button
            asChild
            className="rounded-none border-3 border-double text-xs font-bold"
          >
            <Link href="/ai-lab">Open AI Lab</Link>
          </Button>

          {!isAuthenticated ? (
            <Button
              asChild
              variant="outline"
              className="rounded-none border-3 border-double text-xs font-bold"
            >
              <Link href="/auth">Login / Create Account</Link>
            </Button>
          ) : (
            <Button
              asChild
              variant="outline"
              className="rounded-none border-3 border-double text-xs font-bold"
            >
              <Link href="/me">Account & API Keys</Link>
            </Button>
          )}
        </div>
      </div>

      {/* Two Scanner Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {mainTools.map((tool) => (
          <div
            key={tool.title}
            className="relative border-3 border-double p-4 flex flex-col justify-between gap-4 bg-background"
          >
            <CornerFlourish className="-top-1 -left-1" />
            <CornerFlourish className="-bottom-1 -right-1 rotate-180" />

            <div className="flex flex-col gap-3">
              <h2 className="bg-primary text-primary-foreground font-bold p-1 text-sm w-fit">
                {tool.title}
              </h2>

              <div className="border-l-3 border-double pl-3">
                <p className="text-sm leading-relaxed">{tool.description}</p>
              </div>
            </div>

            <Button
              asChild
              variant="outline"
              className="rounded-none border-3 border-double w-full sm:w-fit text-xs font-bold hover:bg-primary hover:text-primary-foreground"
            >
              <Link href={tool.href}>{tool.buttonText}</Link>
            </Button>
          </div>
        ))}
      </div>

      {/* How it works */}
      <div className="relative border-3 border-double p-4 flex flex-col gap-4 bg-card/40">
        <CornerFlourish className="-top-1 -left-1" />
        <CornerFlourish className="-top-1 -right-1 rotate-90" />
        <CornerFlourish className="-bottom-1 -left-1 -rotate-90" />
        <CornerFlourish className="-bottom-1 -right-1 rotate-180" />

        <h3 className="bg-primary text-primary-foreground font-bold p-1 text-sm w-fit">
          How it works
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {steps.map((item) => (
            <div
              key={item.step}
              className="border-3 border-double p-3 bg-background flex flex-col gap-2"
            >
              <div className="flex items-center gap-2">
                <span className="bg-primary text-primary-foreground font-bold text-xs px-2 py-0.5 border-3 border-double">
                  Step {item.step}
                </span>
                <h4 className="font-bold text-sm text-primary">{item.title}</h4>
              </div>
              <p className="text-xs leading-relaxed border-l-3 border-double pl-3">
                {item.text}
              </p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

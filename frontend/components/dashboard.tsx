"use client";

import { useQuery } from "@tanstack/react-query";
import { LogOut, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Chip } from "@/components/ui/chip";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, type ProxyItem, type Source, type Status } from "@/lib/api";
import { ProxiesView } from "@/components/proxies-view";
import { SourcesView } from "@/components/sources-view";
import { EventsButton } from "@/components/events-dialog";

export function Dashboard() {
  const status = useQuery({
    queryKey: ["status"],
    queryFn: () => api<Status>("status"),
    refetchInterval: 10_000,
  });
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => api<Source[]>("sources") });
  const proxies = useQuery({
    queryKey: ["proxies"],
    queryFn: () => api<ProxyItem[]>("proxies"),
    refetchInterval: (query) =>
      query.state.data?.some((p) => p.status === "pending" || p.status === "queued")
        ? 3_000
        : 15_000,
  });

  async function logout() {
    await fetch("/api/auth/logout", { method: "POST" });
    window.location.href = "/login";
  }

  const s = status.data;
  return (
    <div className="mx-auto max-w-7xl px-4 py-5">
      <header className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="size-5 text-primary" />
          <h1 className="text-base font-semibold">VPN Proxy Manager</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {s && (
            <>
              <Chip
                tone={s.mihomo_ready ? "success" : "danger"}
                title={s.mihomo_error ?? undefined}
              >
                Mihomo {s.mihomo_ready ? "працює" : "недоступний"}
              </Chip>
              <Chip variant="mono">
                {s.proxy_host}:{s.port_range[0]}–{s.port_range[1]}
              </Chip>
            </>
          )}
          <EventsButton />
          <Button variant="ghost" size="sm" onClick={logout}>
            <LogOut /> Вийти
          </Button>
        </div>
      </header>

      {s && !s.mihomo_ready && s.mihomo_error && (
        <div className="mb-4 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-2 text-xs text-destructive">
          Mihomo: {s.mihomo_error}
        </div>
      )}

      <Tabs defaultValue="proxies" className="rounded-lg border bg-card">
        <TabsList>
          <TabsTrigger value="proxies" count={proxies.data?.length}>
            Проксі
          </TabsTrigger>
          <TabsTrigger value="sources" count={sources.data?.length}>
            Джерела
          </TabsTrigger>
        </TabsList>
        <TabsContent value="proxies">
          <ProxiesView
            proxies={proxies.data ?? []}
            loading={proxies.isLoading}
            error={proxies.error}
            sources={sources.data ?? []}
          />
        </TabsContent>
        <TabsContent value="sources">
          <SourcesView sources={sources.data ?? []} loading={sources.isLoading} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

"use client";

import { useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Download, Eye, EyeOff, Plus, RefreshCw, Search, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { CopyButton, ErrorText, Select, timeAgo, timeUntil } from "@/components/common";
import { CreateProxiesDialog } from "@/components/create-proxies-dialog";
import {
  PROVIDER_LABEL,
  api,
  proxyUrl,
  type ProxyItem,
  type ProxyStatus,
  type Source,
} from "@/lib/api";

const STATUS: Record<
  ProxyStatus,
  { label: string; variant: "success" | "warning" | "destructive" | "secondary" }
> =
  {
    queued: { label: "У черзі", variant: "secondary" },
    ready: { label: "Працює", variant: "success" },
    pending: { label: "Перевірка", variant: "warning" },
    failed: { label: "Помилка", variant: "destructive" },
  };

export function ProxiesView({
  proxies,
  loading,
  error,
  sources,
}: {
  proxies: ProxyItem[];
  loading: boolean;
  error: unknown;
  sources: Source[];
}) {
  const queryClient = useQueryClient();
  const [query, setQuery] = useState("");
  const [provider, setProvider] = useState("");
  const [country, setCountry] = useState("");
  const [status, setStatus] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [revealed, setRevealed] = useState<Set<string>>(new Set());
  const [createOpen, setCreateOpen] = useState(false);

  const countries = useMemo(
    () => [...new Set(proxies.map((p) => p.country))].sort(),
    [proxies],
  );
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return proxies.filter(
      (p) =>
        (!provider || p.provider === provider) &&
        (!country || p.country === country) &&
        (!status || p.status === status) &&
        (!q ||
          [p.name, p.server, p.endpoint, p.country, p.city, p.exit_ip ?? "", String(p.port), p.source_name]
            .join(" ")
            .toLowerCase()
            .includes(q)),
    );
  }, [proxies, query, provider, country, status]);

  const visibleSelected = filtered.filter((p) => selected.has(p.id));
  const allSelected = filtered.length > 0 && visibleSelected.length === filtered.length;

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ["proxies"] });
    queryClient.invalidateQueries({ queryKey: ["sources"] });
    queryClient.invalidateQueries({ queryKey: ["status"] });
  };
  const check = useMutation({
    mutationFn: (ids: string[]) => api("proxies/check", { method: "POST", body: { ids } }),
    onSettled: invalidate,
  });
  const remove = useMutation({
    mutationFn: (ids: string[]) => api("proxies/delete", { method: "POST", body: { ids } }),
    onSuccess: () => setSelected(new Set()),
    onSettled: invalidate,
  });

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function exportList(format: "socks5" | "http" | "plain") {
    const rows = (visibleSelected.length ? visibleSelected : filtered).map((p) =>
      format === "plain" ? `${p.host}:${p.port}:${p.username}:${p.password}` : proxyUrl(p, format),
    );
    const blob = new Blob([rows.join("\n") + "\n"], { type: "text/plain" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `proxies-${format}.txt`;
    link.click();
    URL.revokeObjectURL(link.href);
  }

  function confirmDelete(ids: string[]) {
    if (ids.length && window.confirm(`Видалити ${ids.length} проксі? Активні з’єднання буде розірвано.`)) {
      remove.mutate(ids);
    }
  }

  const ids = visibleSelected.map((p) => p.id);

  return (
    <div>
      <div className="flex flex-wrap items-center gap-2 border-b border-line-soft p-3">
        <div className="relative min-w-48 flex-1">
          <Search className="absolute top-1.5 left-2 size-4 text-muted-foreground" />
          <Input
            placeholder="Пошук: сервер, країна, IP, порт…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="pl-8"
          />
        </div>
        <Select value={provider} onChange={(e) => setProvider(e.target.value)} className="w-32">
          <option value="">Усі провайдери</option>
          <option value="surfshark">Surfshark</option>
          <option value="nordvpn">NordVPN</option>
          <option value="nordvpn_wg">NordVPN WG</option>
        </Select>
        <Select value={country} onChange={(e) => setCountry(e.target.value)} className="w-40">
          <option value="">Усі країни</option>
          {countries.map((c) => (
            <option key={c}>{c}</option>
          ))}
        </Select>
        <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-32">
          <option value="">Усі статуси</option>
          <option value="queued">У черзі</option>
          <option value="ready">Працює</option>
          <option value="pending">Перевірка</option>
          <option value="failed">Помилка</option>
        </Select>
        <div className="ml-auto flex items-center gap-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" disabled={!filtered.length}>
                <Download /> Експорт
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuLabel>
                {visibleSelected.length ? `Вибрані (${visibleSelected.length})` : `Усі показані (${filtered.length})`}
              </DropdownMenuLabel>
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => exportList("socks5")}>socks5://user:pass@host:port</DropdownMenuItem>
              <DropdownMenuItem onSelect={() => exportList("http")}>http://user:pass@host:port</DropdownMenuItem>
              <DropdownMenuItem onSelect={() => exportList("plain")}>host:port:user:pass</DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <Button onClick={() => setCreateOpen(true)} disabled={!sources.length}>
            <Plus /> Створити проксі
          </Button>
        </div>
      </div>

      {visibleSelected.length > 0 && (
        <div className="flex items-center gap-2 border-b border-line-soft bg-muted/40 px-3 py-2 text-xs">
          <span>Вибрано: {visibleSelected.length}</span>
          <Button size="sm" variant="outline" onClick={() => check.mutate(ids)} disabled={check.isPending}>
            <RefreshCw className={check.isPending ? "animate-spin" : ""} /> Перевірити
          </Button>
          <Button size="sm" variant="destructive" onClick={() => confirmDelete(ids)} disabled={remove.isPending}>
            <Trash2 /> Видалити
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
            Скасувати
          </Button>
        </div>
      )}

      <div className="px-3">
        <ErrorText error={error ?? check.error ?? remove.error} />
      </div>

      {!sources.length && !loading ? (
        <p className="p-8 text-center text-sm text-muted-foreground">
          Спочатку додайте джерело (Surfshark або NordVPN) у вкладці «Джерела».
        </p>
      ) : !filtered.length ? (
        <p className="p-8 text-center text-sm text-muted-foreground">
          {loading ? "Завантаження…" : proxies.length ? "Нічого не знайдено" : "Ще немає проксі"}
        </p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8">
                <input
                  type="checkbox"
                  aria-label="Вибрати всі"
                  checked={allSelected}
                  onChange={() =>
                    setSelected(allSelected ? new Set() : new Set(filtered.map((p) => p.id)))
                  }
                />
              </TableHead>
              <TableHead>Проксі</TableHead>
              <TableHead>Локація</TableHead>
              <TableHead>Підключення</TableHead>
              <TableHead>Статус</TableHead>
              <TableHead>Вихідний IP</TableHead>
              <TableHead className="text-right">Дії</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.map((p) => {
              const shown = revealed.has(p.id);
              return (
                <TableRow key={p.id} data-state={selected.has(p.id) ? "selected" : undefined}>
                  <TableCell>
                    <input
                      type="checkbox"
                      aria-label={`Вибрати ${p.name}`}
                      checked={selected.has(p.id)}
                      onChange={() => toggle(p.id)}
                    />
                  </TableCell>
                  <TableCell>
                    <div className="font-medium">{p.name}</div>
                    <div className="text-xs text-muted-foreground">
                      {PROVIDER_LABEL[p.provider]} · {p.server}
                      {p.endpoint && <span className="num"> · {p.endpoint}</span>}
                    </div>
                  </TableCell>
                  <TableCell>
                    <div>{p.country}</div>
                    {p.city && <div className="text-xs text-muted-foreground">{p.city}</div>}
                  </TableCell>
                  <TableCell>
                    <div className="num text-xs">
                      {p.host}:{p.port}
                    </div>
                    <div className="num flex items-center gap-1 text-xs text-muted-foreground">
                      <span>
                        {p.username}:{shown ? p.password : "••••••••"}
                      </span>
                      <button
                        type="button"
                        aria-label={shown ? "Сховати пароль" : "Показати пароль"}
                        className="text-dim hover:text-foreground"
                        onClick={() =>
                          setRevealed((prev) => {
                            const next = new Set(prev);
                            if (next.has(p.id)) next.delete(p.id);
                            else next.add(p.id);
                            return next;
                          })
                        }
                      >
                        {shown ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                      </button>
                    </div>
                  </TableCell>
                  <TableCell>
                    <Badge variant={STATUS[p.status].variant}>{STATUS[p.status].label}</Badge>
                    {p.error && p.status !== "ready" && (
                      <div className="mt-1 w-56 text-xs whitespace-normal break-words text-destructive">{p.error}</div>
                    )}
                    <div className="mt-0.5 text-xs text-dim">
                      {p.status === "queued" ? timeUntil(p.activate_at) : timeAgo(p.checked_at)}
                    </div>
                  </TableCell>
                  <TableCell>
                    <div className="num text-xs">{p.exit_ip ?? "—"}</div>
                    {p.latency_ms !== null && (
                      <div className="num text-xs text-muted-foreground">{p.latency_ms} мс</div>
                    )}
                  </TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    <CopyButton value={proxyUrl(p, "socks5")} label="Копіювати socks5://" />
                    <CopyButton value={proxyUrl(p, "http")} label="Копіювати http://" />
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label="Перевірити"
                      onClick={() => check.mutate([p.id])}
                      disabled={check.isPending}
                    >
                      <RefreshCw
                        className={check.isPending && check.variables?.includes(p.id) ? "animate-spin" : ""}
                      />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label="Видалити"
                      onClick={() => confirmDelete([p.id])}
                    >
                      <Trash2 className="text-destructive" />
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}

      <CreateProxiesDialog open={createOpen} onOpenChange={setCreateOpen} sources={sources} />
    </div>
  );
}

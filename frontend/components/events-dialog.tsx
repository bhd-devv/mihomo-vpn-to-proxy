"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, ChevronRight, Trash2, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { StatusDot, type DotTone } from "@/components/ui/chip";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ErrorText, timeAgo } from "@/components/common";
import { api, type EventKind, type Events, type ProxyEvent } from "@/lib/api";
import { cn } from "@/lib/utils";

const TONE: Record<EventKind, DotTone> = {
  down: "danger",
  outage: "danger",
  moved: "warning",
  ip_changed: "warning",
  recovered: "success",
  outage_over: "success",
};

const DOWN_REASON: Record<string, string> = {
  never_worked: "Проксі ще жодного разу не запрацював, тож автопереїзд не застосовується.",
  moves_exhausted:
    "Переїзди на інші сервери не допомогли. Перевірка триває, проксі оживе, коли сервер відновиться.",
  no_free_server: "Немає вільного сервера в цій країні для переїзду.",
  moves_disabled: "Автопереїзд вимкнено (MAX_MOVES=0). Проксі чекає, поки сервер відновиться.",
};

// "ua-iev.prod.surfshark.com 1.2.3.4" → "ua-iev 1.2.3.4"; Nord hosts stay whole.
function shortServer(name: unknown, endpoint: unknown): string {
  const host = String(name ?? "").replace(/\.prod\.surfshark\.com$/, "");
  return [host, endpoint].filter(Boolean).join(" ");
}

function fullServer(name: unknown, endpoint: unknown): string {
  return [name, endpoint].filter(Boolean).join(" ");
}

function dateTime(value: unknown): string {
  return value ? new Date(String(value)).toLocaleString("uk-UA") : "—";
}

function title(e: ProxyEvent): string {
  const d = e.data;
  switch (e.kind) {
    case "moved":
      return `Переїхав на інший сервер: ${shortServer(d.from_server, d.from_endpoint)} → ${shortServer(d.to_server, d.to_endpoint)}`;
    case "down":
      return "Не передає трафік";
    case "recovered":
      return `Знову працює, вихідний IP ${d.exit_ip}`;
    case "ip_changed":
      return `Змінився вихідний IP: ${d.old} → ${d.new}`;
    case "outage":
      return "Не працює жоден проксі";
    case "outage_over":
      return "Зв'язок відновився";
  }
}

/** Label/value rows shown when a notification is expanded. */
function details(e: ProxyEvent): [string, string][] {
  const d = e.data;
  const rows: [string, string][] = [];
  if (e.proxy_name) rows.push(["Проксі", e.proxy_name]);
  rows.push(["Час", dateTime(e.created_at)]);
  switch (e.kind) {
    case "moved":
      rows.push(["Звідки", fullServer(d.from_server, d.from_endpoint)]);
      rows.push(["Куди", fullServer(d.to_server, d.to_endpoint)]);
      rows.push([
        "Що далі",
        "Порт, логін і пароль ті самі. Вихідний IP зміниться, нова адреса з'явиться окремим сповіщенням після перевірки.",
      ]);
      if (d.error) rows.push(["Помилка перед переїздом", String(d.error)]);
      break;
    case "down":
      rows.push(["Чому не переїхав", DOWN_REASON[String(d.reason)] ?? String(d.reason)]);
      if (d.error) rows.push(["Помилка", String(d.error)]);
      break;
    case "recovered":
      rows.push(["Вихідний IP", String(d.exit_ip)]);
      rows.push(["Останній раз працював", dateTime(d.since)]);
      break;
    case "ip_changed":
      rows.push(["Був", String(d.old)]);
      rows.push(["Став", String(d.new)]);
      break;
    case "outage":
      rows.push(["Перевірено проксі", String(d.proxies)]);
      rows.push([
        "Що це означає",
        "Схоже, у сервера немає інтернету або Mihomo недоступний. Автопереїзд призупинено, щоб не переносити робочі проксі.",
      ]);
      break;
    case "outage_over":
      rows.push(["Що це означає", "Проксі знову проходять перевірку, автопереїзд працює як зазвичай."]);
      break;
  }
  return rows;
}

function EventRow({
  event,
  fresh,
  onDelete,
  deleting,
}: {
  event: ProxyEvent;
  fresh: boolean;
  onDelete: () => void;
  deleting: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <li className={cn("group", fresh && "bg-muted/40")}>
      <div className="flex items-start gap-1 py-1.5 pr-1">
        <button
          type="button"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
          className="flex min-w-0 flex-1 items-start gap-2 rounded-md px-1 py-1 text-left hover:bg-muted/60"
        >
          <ChevronRight
            className={cn(
              "mt-0.5 size-4 shrink-0 text-dim transition-transform",
              open && "rotate-90",
            )}
          />
          <StatusDot tone={TONE[event.kind]} className="mt-1.5" />
          <span className="min-w-0 flex-1 text-sm">
            {event.proxy_name && (
              <span className="text-muted-foreground">{event.proxy_name}: </span>
            )}
            <span className="font-medium">{title(event)}</span>
          </span>
          <time
            className="num shrink-0 pt-0.5 text-xs text-dim"
            dateTime={event.created_at}
            title={dateTime(event.created_at)}
          >
            {timeAgo(event.created_at)}
          </time>
        </button>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onDelete}
          disabled={deleting}
          aria-label="Видалити сповіщення"
          title="Видалити"
          className="shrink-0 text-dim hover:text-destructive"
        >
          <X />
        </Button>
      </div>
      {open && (
        <dl className="mb-2 ml-9 mr-10 grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1 rounded-md border bg-background px-3 py-2 text-xs">
          {details(event).map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-dim">{label}</dt>
              <dd className="break-words">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
}

export function EventsButton() {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  // Events that were already read when the list opened; the rest stay highlighted.
  const [seenBefore, setSeenBefore] = useState<Set<string>>(new Set());

  const events = useQuery({
    queryKey: ["events"],
    queryFn: () => api<Events>("events?limit=500"),
    refetchInterval: 15_000,
  });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ["events"] });
  const markRead = useMutation({
    mutationFn: () => api("events/read", { method: "POST" }),
    onSuccess: refresh,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`events/${id}`, { method: "DELETE" }),
    onSuccess: refresh,
  });
  const clear = useMutation({
    mutationFn: () => api("events", { method: "DELETE" }),
    onSuccess: () => {
      setConfirmClear(false);
      refresh();
    },
  });
  const unread = events.data?.unread ?? 0;
  const list = events.data?.events ?? [];

  function toggle(next: boolean) {
    if (next) {
      setSeenBefore(new Set(events.data?.events.filter((e) => e.read).map((e) => e.id)));
    } else {
      setConfirmClear(false);
    }
    // Opening marks everything read; closing does it again for events that came in meanwhile.
    if (unread > 0) markRead.mutate();
    setOpen(next);
  }

  return (
    <>
      <Button
        variant="ghost"
        size="sm"
        onClick={() => toggle(true)}
        aria-label={unread ? `Сповіщення: ${unread} нових` : "Сповіщення"}
      >
        <Bell />
        Сповіщення
        {unread > 0 && (
          <span className="num ml-0.5 rounded-full bg-destructive px-1.5 text-[11px] leading-4 text-white">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </Button>
      <Dialog open={open} onOpenChange={toggle}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Сповіщення</DialogTitle>
            <DialogDescription>
              Переїзди на інші сервери, зміни вихідного IP і проксі, що не передають трафік.
              Натисніть на сповіщення, щоб побачити деталі. Зберігаються 30 днів.
            </DialogDescription>
          </DialogHeader>
          <ErrorText error={events.error ?? remove.error ?? clear.error} />
          {list.length === 0 ? (
            <p className="py-6 text-center text-sm text-dim">
              {events.isLoading ? "Завантаження…" : "Сповіщень немає."}
            </p>
          ) : (
            <>
              <ul className="-mx-2 max-h-[60vh] divide-y overflow-y-auto">
                {list.map((e) => (
                  <EventRow
                    key={e.id}
                    event={e}
                    fresh={!seenBefore.has(e.id)}
                    onDelete={() => remove.mutate(e.id)}
                    deleting={remove.isPending && remove.variables === e.id}
                  />
                ))}
              </ul>
              <div className="flex items-center justify-between gap-2 border-t pt-3">
                <span className="num text-xs text-dim">Усього: {list.length}</span>
                {confirmClear ? (
                  <div className="flex items-center gap-2">
                    <span className="text-xs">Видалити всі сповіщення ({list.length})?</span>
                    <Button variant="outline" size="sm" onClick={() => setConfirmClear(false)}>
                      Скасувати
                    </Button>
                    <Button
                      variant="destructive"
                      size="sm"
                      onClick={() => clear.mutate()}
                      disabled={clear.isPending}
                    >
                      Видалити всі
                    </Button>
                  </div>
                ) : (
                  <Button variant="outline" size="sm" onClick={() => setConfirmClear(true)}>
                    <Trash2 /> Очистити всі
                  </Button>
                )}
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}

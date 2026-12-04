"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorText, Select } from "@/components/common";
import { PROVIDER_LABEL, api, type Countries, type Source } from "@/lib/api";

type Result = { created: string[]; failed: string[] };

const CATALOG_LABEL = {
  surfshark: "Сервери з API Surfshark, оновлено",
  gluetun: "API Surfshark недоступне, каталог gluetun від",
  nordvpn: "Сервери з API NordVPN, оновлено",
  builtin: "",
} as const;

export function CreateProxiesDialog({
  open,
  onOpenChange,
  sources,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  sources: Source[];
}) {
  const queryClient = useQueryClient();
  const [sourceId, setSourceId] = useState("");
  const [chosenCountry, setCountry] = useState("");
  const [count, setCount] = useState(1);
  const [result, setResult] = useState<Result | null>(null);

  const source = sources.find((s) => s.id === sourceId) ?? sources[0];

  const countries = useQuery({
    queryKey: ["countries", source?.provider, source?.id],
    queryFn: () =>
      api<Countries>(`countries?provider=${source!.provider}&source_id=${source!.id}`),
    enabled: open && !!source,
  });
  const options = countries.data?.countries;
  const country =
    options?.find((c) => c.name === chosenCountry)?.name ??
    (options?.find((c) => c.available > 0) ?? options?.[0])?.name ??
    "";
  const selected = options?.find((c) => c.name === country);
  // One proxy per server per source, so the country's free servers cap the count.
  const maxCount = Math.max(1, Math.min(50, selected?.available ?? 50));
  const amount = Math.min(count, maxCount);

  const create = useMutation({
    mutationFn: () =>
      api<Result>("proxies", {
        method: "POST",
        body: { source_id: source!.id, country, count: amount },
      }),
    onSuccess: (data) => {
      setResult(data);
      queryClient.invalidateQueries({ queryKey: ["proxies"] });
      queryClient.invalidateQueries({ queryKey: ["sources"] });
      queryClient.invalidateQueries({ queryKey: ["countries"] });
    },
  });

  function close() {
    setResult(null);
    create.reset();
    onOpenChange(false);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => (next ? onOpenChange(true) : close())}
    >
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Створити проксі</DialogTitle>
          <DialogDescription>
            Сервери обираються автоматично. Кожен проксі отримує свій порт, логін і пароль.
          </DialogDescription>
        </DialogHeader>

        <form
          id="create-proxies"
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="cp-source">Джерело</Label>
            <Select
              id="cp-source"
              value={source?.id ?? ""}
              onChange={(e) => {
                setSourceId(e.target.value);
                setCountry("");
              }}
            >
              {sources.map((s) => (
                <option key={s.id} value={s.id}>
                  {PROVIDER_LABEL[s.provider]} · {s.name}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="cp-country">Країна</Label>
            <Select
              id="cp-country"
              value={country}
              onChange={(e) => setCountry(e.target.value)}
              disabled={!options?.length}
            >
              {options?.map((c) => (
                <option key={c.name} value={c.name} disabled={c.available === 0}>
                  {c.name}
                  {c.virtual ? " (віртуальна)" : ""} — вільно {c.available} з {c.servers}
                </option>
              ))}
            </Select>
            {countries.isLoading && <p className="text-xs text-dim">Завантаження серверів…</p>}
            {countries.data?.catalog_date && (
              <p className="text-xs text-dim">
                {countries.data.catalog_source === "builtin"
                  ? "API NordVPN недоступне, використовуються загальні адреси *.socks.nordhold.net"
                  : `${CATALOG_LABEL[countries.data.catalog_source ?? "gluetun"]} ${new Date(
                      countries.data.catalog_date,
                    ).toLocaleString("uk-UA")}`}
              </p>
            )}
            <ErrorText error={countries.error} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="cp-count">Кількість</Label>
            <Input
              id="cp-count"
              type="number"
              min={1}
              max={maxCount}
              value={amount}
              onChange={(e) =>
                setCount(Math.min(maxCount, Math.max(1, Number(e.target.value) || 1)))
              }
            />
            {selected && selected.available > 0 && selected.available < 50 && (
              <p className="text-xs text-dim">
                Максимум {selected.available}: один проксі з цього джерела на кожен сервер
                (IP). Щоб мати більше, додайте ще одне джерело (інший ключ).
              </p>
            )}
          </div>
          <ErrorText error={create.error} />
          {result && (
            <div className="rounded-md border bg-muted/40 p-2 text-xs">
              <p>
                Створено: <b>{result.created.length}</b>. Вони запускаються по черзі з
                випадковою паузою 5–30 с між проксі, щоб не створювати сплеск підключень до
                провайдера, і перевіряться автоматично.
              </p>
              {result.failed.length > 0 && (
                <ul className="mt-1 list-disc pl-4 text-destructive">
                  {[...new Set(result.failed)].map((reason) => (
                    <li key={reason}>
                      {result.failed.filter((r) => r === reason).length} × {reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>

        <DialogFooter>
          <Button variant="outline" onClick={close}>
            {result ? "Закрити" : "Скасувати"}
          </Button>
          <Button
            type="submit"
            form="create-proxies"
            disabled={create.isPending || !source || !country || selected?.available === 0}
          >
            {create.isPending ? "Створення…" : `Створити ${amount}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

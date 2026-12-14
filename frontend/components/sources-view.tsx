"use client";

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { ErrorText, Select, Textarea } from "@/components/common";
import { PROVIDER_LABEL, api, type Provider, type Source } from "@/lib/api";

export function SourcesView({ sources, loading }: { sources: Source[]; loading: boolean }) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const remove = useMutation({
    mutationFn: (id: string) => api(`sources/${id}`, { method: "DELETE" }),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ["sources"] });
      queryClient.invalidateQueries({ queryKey: ["proxies"] });
    },
  });

  return (
    <div>
      <div className="flex items-center justify-between gap-2 border-b border-line-soft p-3">
        <p className="text-xs text-muted-foreground">
          Облікові дані VPN-провайдерів. Секрети зберігаються зашифрованими і більше не
          показуються.
        </p>
        <Button onClick={() => setOpen(true)}>
          <Plus /> Додати джерело
        </Button>
      </div>
      <div className="px-3">
        <ErrorText error={remove.error} />
      </div>
      {!sources.length ? (
        <p className="p-8 text-center text-sm text-muted-foreground">
          {loading ? "Завантаження…" : "Джерел ще немає"}
        </p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Назва</TableHead>
              <TableHead>Провайдер</TableHead>
              <TableHead>Відбиток</TableHead>
              <TableHead>Проксі</TableHead>
              <TableHead>Додано</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {sources.map((s) => (
              <TableRow key={s.id}>
                <TableCell className="font-medium">{s.name}</TableCell>
                <TableCell>{PROVIDER_LABEL[s.provider]}</TableCell>
                <TableCell className="num text-xs text-muted-foreground">{s.fingerprint}</TableCell>
                <TableCell className="num">{s.proxies}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {new Date(s.created_at).toLocaleString("uk-UA")}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    aria-label="Видалити джерело"
                    disabled={remove.isPending}
                    onClick={() => {
                      if (
                        window.confirm(
                          `Видалити джерело «${s.name}» разом з ${s.proxies} проксі?`,
                        )
                      )
                        remove.mutate(s.id);
                    }}
                  >
                    <Trash2 className="text-destructive" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <AddSourceDialog open={open} onOpenChange={setOpen} />
    </div>
  );
}

function AddSourceDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const [provider, setProvider] = useState<Provider>("surfshark");
  const create = useMutation({
    mutationFn: (body: Record<string, string>) => api("sources", { method: "POST", body }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sources"] });
      onOpenChange(false);
    },
  });

  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const body: Record<string, string> = { provider };
    for (const [key, value] of form.entries()) {
      if (typeof value === "string" && value.trim()) body[key] = value;
    }
    create.mutate(body);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) create.reset();
        onOpenChange(next);
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Додати джерело</DialogTitle>
          <DialogDescription>
            {provider === "surfshark"
              ? "Surfshark → VPN → Manual setup → WireGuard: згенеруйте пару ключів і вставте приватний ключ або завантажений .conf."
              : provider === "nordvpn_wg"
                ? "Nord Account → NordVPN → Manual setup → Generate new token. Токен одноразово обмінюється на ключ NordLynx і не зберігається."
                : "Nord Account → NordVPN → Manual setup: service credentials (не email і пароль акаунта)."}
          </DialogDescription>
        </DialogHeader>
        <form id="add-source" onSubmit={submit} className="space-y-3" autoComplete="off">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="src-provider">Провайдер</Label>
              <Select
                id="src-provider"
                value={provider}
                onChange={(e) => {
                  setProvider(e.target.value as Provider);
                  create.reset();
                }}
              >
                <option value="surfshark">Surfshark (WireGuard)</option>
                <option value="nordvpn">NordVPN (SOCKS5)</option>
                <option value="nordvpn_wg">NordVPN (WireGuard / NordLynx)</option>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="src-name">Назва</Label>
              <Input id="src-name" name="name" placeholder={PROVIDER_LABEL[provider]} />
            </div>
          </div>
          {provider === "surfshark" ? (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="src-key">Приватний ключ WireGuard</Label>
                <Input
                  id="src-key"
                  name="private_key"
                  type="password"
                  className="font-mono"
                  placeholder="base64, 44 символи"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="src-profile">або вміст .conf (необов’язково)</Label>
                <Textarea
                  id="src-profile"
                  name="profile"
                  rows={7}
                  placeholder={"[Interface]\nPrivateKey = …\nAddress = 10.14.0.2/16\nDNS = …\n\n[Peer]\nPublicKey = …\nAllowedIPs = 0.0.0.0/0\nEndpoint = xx-xxx.prod.surfshark.com:51820"}
                />
              </div>
            </>
          ) : provider === "nordvpn_wg" ? (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="src-token">Access token</Label>
                <Input id="src-token" name="token" type="password" className="font-mono" />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="src-lynx-key">або приватний ключ NordLynx</Label>
                <Input
                  id="src-lynx-key"
                  name="private_key"
                  type="password"
                  className="font-mono"
                  placeholder="base64, 44 символи"
                />
              </div>
            </>
          ) : (
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label htmlFor="src-user">Service username</Label>
                <Input id="src-user" name="username" className="font-mono" required />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="src-pass">Service password</Label>
                <Input id="src-pass" name="password" type="password" className="font-mono" required />
              </div>
            </div>
          )}
          <ErrorText error={create.error} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Скасувати
          </Button>
          <Button type="submit" form="add-source" disabled={create.isPending}>
            {create.isPending ? "Збереження…" : "Зберегти"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

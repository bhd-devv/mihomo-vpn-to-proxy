import * as React from "react"

import { cn } from "@/lib/utils"

function Panel({ className, ...props }: React.ComponentProps<"section">) {
  return (
    <section
      data-slot="panel"
      className={cn("min-w-0 rounded-lg border bg-card text-card-foreground", className)}
      {...props}
    />
  )
}

function PanelHeader({
  className,
  title,
  description,
  children,
  ...props
}: Omit<React.ComponentProps<"div">, "title"> & {
  title: React.ReactNode
  description?: React.ReactNode
}) {
  return (
    <div
      data-slot="panel-header"
      className={cn(
        "flex min-h-11 flex-wrap items-center justify-between gap-2 border-b border-line-soft px-4 py-2",
        className
      )}
      {...props}
    >
      <div className="min-w-0">
        <h2 className="text-xs font-semibold tracking-[0.08em] text-muted-foreground uppercase">
          {title}
        </h2>
        {description && <p className="mt-0.5 text-xs text-dim">{description}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  )
}

function PanelBody({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="panel-body" className={cn("p-4", className)} {...props} />
}

function DataRow({
  label,
  children,
  className,
}: {
  label: React.ReactNode
  children: React.ReactNode
  className?: string
}) {
  return (
    <div className={cn("flex min-w-0 items-baseline justify-between gap-3 text-sm", className)}>
      <span className="shrink-0 text-muted-foreground">{label}</span>
      <span className="num min-w-0 truncate text-right">{children}</span>
    </div>
  )
}

export { DataRow, Panel, PanelBody, PanelHeader }

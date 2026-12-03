import * as React from "react"
import { cva, type VariantProps } from "class-variance-authority"

import { cn } from "@/lib/utils"

const chipVariants = cva(
  "inline-flex h-6 max-w-full shrink-0 items-center gap-1.5 rounded-[5px] border px-2 text-xs whitespace-nowrap",
  {
    variants: {
      variant: {
        outline: "border-border text-muted-foreground",
        solid: "border-border bg-secondary text-foreground",
        mono: "num border-border text-muted-foreground",
      },
    },
    defaultVariants: {
      variant: "outline",
    },
  }
)

const dotVariants = cva("inline-block size-[7px] shrink-0 rounded-full ring-2", {
  variants: {
    tone: {
      success: "bg-success ring-success/15",
      warning: "bg-warning ring-warning/15",
      danger: "bg-destructive ring-destructive/15",
      info: "bg-info ring-info/15",
      idle: "bg-dim ring-transparent",
    },
  },
  defaultVariants: {
    tone: "idle",
  },
})

type DotTone = NonNullable<VariantProps<typeof dotVariants>["tone"]>

function StatusDot({ tone, className }: { tone: DotTone; className?: string }) {
  return <span aria-hidden="true" className={cn(dotVariants({ tone }), className)} />
}

function Chip({
  className,
  variant,
  tone,
  children,
  ...props
}: React.ComponentProps<"span"> &
  VariantProps<typeof chipVariants> & { tone?: DotTone }) {
  return (
    <span data-slot="chip" className={cn(chipVariants({ variant }), className)} {...props}>
      {tone && <StatusDot tone={tone} />}
      {children}
    </span>
  )
}

export { Chip, StatusDot, type DotTone }

"use client";

import * as React from "react";

import { zodResolver } from "@hookform/resolvers/zod";
import { KeyRound } from "lucide-react";
import { useForm } from "react-hook-form";
import z from "zod";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

const tokenFormSchema = z.object({
  token: z.string().trim().min(1, "Paste the admin token to continue."),
});
type TokenFormValues = z.infer<typeof tokenFormSchema>;

/** Admin sign-in gate for the Config section -- ported from the existing
 * dashboard/frontend/src/components/ConfigPage.jsx's `TokenGate`. */
export function TokenGate({
  onAuthenticated,
  banner,
}: {
  onAuthenticated: (token: string) => void;
  banner: string | null;
}) {
  const form = useForm<TokenFormValues>({ resolver: zodResolver(tokenFormSchema), defaultValues: { token: "" } });

  function handleSubmit(values: TokenFormValues) {
    onAuthenticated(values.token.trim());
    form.reset();
  }

  return (
    <Card className="mx-auto max-w-lg">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="size-4" />
          Admin sign-in required
        </CardTitle>
        <CardDescription>
          The guardrail-policy view and the vendor/API-key registry are gated behind an admin bearer token (
          <code>DASHBOARD_ADMIN_TOKEN</code>). If this dashboard process generated one itself (no env var was set), it
          was printed <strong>once</strong> to that process&apos;s own stderr log at startup -- check there if you
          don&apos;t already have one.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {banner && (
          <Alert variant="destructive">
            <AlertTitle>{banner}</AlertTitle>
          </Alert>
        )}
        <form onSubmit={form.handleSubmit(handleSubmit)} className="space-y-3">
          <Field>
            <FieldLabel htmlFor="admin-token">Admin token</FieldLabel>
            <Input
              id="admin-token"
              type="password"
              autoComplete="off"
              placeholder="paste the DASHBOARD_ADMIN_TOKEN value"
              autoFocus
              {...form.register("token")}
            />
            <FieldError errors={[form.formState.errors.token]} />
          </Field>
          <Button type="submit">Continue</Button>
        </form>
        <p className="text-muted-foreground text-xs">
          Stored only in this browser tab&apos;s <code>sessionStorage</code> -- cleared automatically when the tab or
          browser closes, and never written to <code>localStorage</code>.
        </p>
      </CardContent>
    </Card>
  );
}

"use client";

import * as React from "react";

import { zodResolver } from "@hookform/resolvers/zod";
import { Controller, useForm } from "react-hook-form";
import z from "zod";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldSet } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Switch } from "@/components/ui/switch";
import { ApiError, createVendor, type VendorCreateInput, type VendorRecord } from "@/lib/api";

// Mirrors dashboard/vendors.py's _FORBIDDEN_ENV_VAR_EXACT/
// _FORBIDDEN_ENV_VAR_PREFIXES exactly, so a client typing one of these gets
// an immediate, specific message instead of waiting on a round-trip 422.
// The server re-validates this regardless -- this is a UX nicety only,
// never the real boundary.
const ENV_VAR_PATTERN = /^[A-Z_][A-Z0-9_]*$/;
const FORBIDDEN_ENV_VARS_EXACT = new Set(["DASHBOARD_ADMIN_TOKEN", "DASHBOARD_ENCRYPTION_KEY"]);
const FORBIDDEN_ENV_VAR_PREFIXES = ["POSTGRES_"];

function isForbiddenEnvVar(name: string): boolean {
  return FORBIDDEN_ENV_VARS_EXACT.has(name) || FORBIDDEN_ENV_VAR_PREFIXES.some((prefix) => name.startsWith(prefix));
}

function apiErrorText(err: unknown): string {
  if (err instanceof ApiError) {
    return err.details && err.details.length ? `${err.message} -- ${err.details.join("; ")}` : err.message;
  }
  return String(err);
}

const vendorFormSchema = z
  .object({
    vendorLabel: z.string().trim().min(1, "Vendor label is required."),
    providerType: z.enum(["local", "openai", "anthropic"]),
    keyChoice: z.enum(["env_var", "encrypted"]),
    baseUrl: z.string(),
    modelDefault: z.string(),
    envVarName: z.string(),
    apiKeyRaw: z.string(),
    poolGroup: z.string(),
    enabled: z.boolean(),
  })
  .superRefine((values, ctx) => {
    if (values.providerType === "local") return;
    if (values.keyChoice === "env_var") {
      const name = values.envVarName.trim();
      if (!name) {
        ctx.addIssue({ code: "custom", path: ["envVarName"], message: "An environment variable name is required." });
      } else if (!ENV_VAR_PATTERN.test(name)) {
        ctx.addIssue({
          code: "custom",
          path: ["envVarName"],
          message: "Must match ^[A-Z_][A-Z0-9_]*$ (e.g. GROQ_API_1).",
        });
      } else if (isForbiddenEnvVar(name)) {
        ctx.addIssue({
          code: "custom",
          path: ["envVarName"],
          message: `${name} is one of this dashboard's own control-plane secrets and is refused as a vendor key reference.`,
        });
      }
    } else if (!values.apiKeyRaw) {
      ctx.addIssue({
        code: "custom",
        path: ["apiKeyRaw"],
        message: "An API key value is required to encrypt and store.",
      });
    }
    if (values.baseUrl.trim() && !values.modelDefault.trim()) {
      ctx.addIssue({
        code: "custom",
        path: ["modelDefault"],
        message: "model_default is required whenever base_url is set (e.g. for Groq/NVIDIA NIM).",
      });
    }
  });
type VendorFormValues = z.infer<typeof vendorFormSchema>;

const defaultValues: VendorFormValues = {
  vendorLabel: "",
  providerType: "openai",
  keyChoice: "env_var",
  baseUrl: "",
  modelDefault: "",
  envVarName: "",
  apiKeyRaw: "",
  poolGroup: "",
  enabled: true,
};

/**
 * Registering a vendor here only writes a row into llm_vendors. Nothing in
 * orchestrator/ or agents/ reads that table yet (dashboard/vendors.py's own
 * module docstring) -- this is the storage/management half of "add more API
 * keys or vendors for the app to use", not a live routing switch. Ported
 * from the existing dashboard/frontend/src/components/ConfigPage.jsx's
 * `AddVendorForm`.
 */
export function AddVendorForm({
  onCreated,
  onUnauthorized,
}: {
  onCreated: (vendor: VendorRecord) => void;
  onUnauthorized: (message: string) => void;
}) {
  const [submitting, setSubmitting] = React.useState(false);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [justCreatedLabel, setJustCreatedLabel] = React.useState<string | null>(null);

  const form = useForm<VendorFormValues>({ resolver: zodResolver(vendorFormSchema), defaultValues });
  const providerType = form.watch("providerType");
  const keyChoice = form.watch("keyChoice");
  const baseUrl = form.watch("baseUrl");
  const isLocal = providerType === "local";

  async function onSubmit(values: VendorFormValues) {
    setFormError(null);
    setSubmitting(true);

    const payload: VendorCreateInput = {
      vendor_label: values.vendorLabel.trim(),
      provider_type: values.providerType,
      api_key_source: isLocal ? "none" : values.keyChoice,
      enabled: values.enabled,
    };
    if (values.baseUrl.trim()) payload.base_url = values.baseUrl.trim();
    if (values.modelDefault.trim()) payload.model_default = values.modelDefault.trim();
    if (values.poolGroup.trim()) payload.pool_group = values.poolGroup.trim();
    if (!isLocal && values.keyChoice === "env_var") payload.api_key_env_var = values.envVarName.trim();
    if (!isLocal && values.keyChoice === "encrypted") payload.api_key = values.apiKeyRaw;

    try {
      const created = await createVendor(payload);
      onCreated(created);
      setJustCreatedLabel(created.vendor_label);
      // Reset the whole form -- and ESPECIALLY the raw key field, which
      // must never be left sitting in this component's state (visible or
      // not) once it has been successfully sent and encrypted server-side.
      form.reset(defaultValues);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized("Admin token rejected while creating a vendor -- please sign in again.");
      } else {
        setFormError(apiErrorText(err));
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form
      onSubmit={form.handleSubmit(onSubmit)}
      className="space-y-4"
      onChange={() => {
        setFormError(null);
        setJustCreatedLabel(null);
      }}
    >
      <FieldGroup>
        <Field>
          <FieldLabel htmlFor="vendor-label">Vendor label</FieldLabel>
          <Input
            id="vendor-label"
            placeholder='e.g. "groq", "nvidia_nim", "openai-prod"'
            {...form.register("vendorLabel")}
          />
          <FieldError errors={[form.formState.errors.vendorLabel]} />
        </Field>

        <Field>
          <FieldLabel>Provider type</FieldLabel>
          <Controller
            control={form.control}
            name="providerType"
            render={({ field }) => (
              <RadioGroup
                value={field.value}
                onValueChange={(next) => {
                  field.onChange(next);
                  if (next === "local") {
                    // provider_type='local' requires api_key_source='none'
                    // -- drop anything typed into either key path the
                    // instant it stops being reachable through this form.
                    form.setValue("apiKeyRaw", "");
                    form.setValue("envVarName", "");
                  }
                }}
              >
                <Label className="flex items-center gap-2 font-normal">
                  <RadioGroupItem value="local" /> local (Ollama -- no key needed)
                </Label>
                <Label className="flex items-center gap-2 font-normal">
                  <RadioGroupItem value="openai" /> openai (incl. OpenAI-compatible: Groq, NVIDIA NIM, etc.)
                </Label>
                <Label className="flex items-center gap-2 font-normal">
                  <RadioGroupItem value="anthropic" /> anthropic
                </Label>
              </RadioGroup>
            )}
          />
        </Field>

        {isLocal ? (
          <Field>
            <FieldLabel htmlFor="vendor-base-url">Base URL (optional -- defaults to http://localhost:11434)</FieldLabel>
            <Input id="vendor-base-url" placeholder="http://localhost:11434" {...form.register("baseUrl")} />
            <FieldDescription>
              Ollama needs no API key at all -- that is the one provider type with zero BYOK concept.
            </FieldDescription>
          </Field>
        ) : (
          <>
            <Field>
              <FieldLabel htmlFor="vendor-base-url">
                Base URL{" "}
                {providerType === "openai"
                  ? "(leave blank for OpenAI itself; set this for Groq or NVIDIA NIM)"
                  : "(leave blank for Anthropic itself)"}
              </FieldLabel>
              <Input
                id="vendor-base-url"
                placeholder={
                  providerType === "openai" ? "https://api.groq.com/openai/v1" : "https://api.anthropic.com/v1"
                }
                {...form.register("baseUrl")}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="vendor-model-default">
                Model default {baseUrl.trim() ? "(required once base_url is set)" : "(optional)"}
              </FieldLabel>
              <Input
                id="vendor-model-default"
                placeholder={providerType === "openai" ? "e.g. llama-3.3-70b-versatile" : "e.g. claude-sonnet-4-5"}
                {...form.register("modelDefault")}
              />
              <FieldError errors={[form.formState.errors.modelDefault]} />
            </Field>

            <FieldSet>
              <FieldLabel>API key source</FieldLabel>
              <Controller
                control={form.control}
                name="keyChoice"
                render={({ field }) => (
                  <RadioGroup
                    value={field.value}
                    onValueChange={(next) => {
                      field.onChange(next);
                      // Never leave a previously-typed secret sitting in
                      // this form's state once it has moved off the path
                      // that would submit it -- not just "not sent",
                      // actually cleared from the input.
                      if (next !== "encrypted") form.setValue("apiKeyRaw", "");
                      if (next !== "env_var") form.setValue("envVarName", "");
                    }}
                  >
                    <Label className="flex items-start gap-2 font-normal">
                      <RadioGroupItem value="env_var" className="mt-0.5" />
                      Reference an existing environment variable (preferred -- zero-storage, nothing encrypted or
                      persisted here at all)
                    </Label>
                    {keyChoice === "env_var" && (
                      <Input placeholder="GROQ_API_1" className="ml-6 w-auto" {...form.register("envVarName")} />
                    )}
                    <Label className="flex items-start gap-2 font-normal">
                      <RadioGroupItem value="encrypted" className="mt-0.5" />
                      Paste an API key (Fernet-encrypted at rest; never shown or returned again after saving)
                    </Label>
                    {keyChoice === "encrypted" && (
                      <Input
                        type="password"
                        autoComplete="off"
                        placeholder="paste the raw key"
                        className="ml-6 w-auto"
                        {...form.register("apiKeyRaw")}
                      />
                    )}
                  </RadioGroup>
                )}
              />
              <FieldError errors={[form.formState.errors.envVarName, form.formState.errors.apiKeyRaw]} />
            </FieldSet>

            <Alert>
              <AlertDescription>
                Security note: an admin-token holder can use a vendor&apos;s &quot;Test connection&quot; button to make
                this server read <em>any</em> environment variable it can see (other than this dashboard&apos;s own
                secrets) and send it to an attacker-controlled base_url -- treat the admin token itself with the same
                care as a credential with broad read access to this process&apos;s environment.
              </AlertDescription>
            </Alert>
          </>
        )}

        <Field>
          <FieldLabel htmlFor="vendor-pool-group">Pool group (optional)</FieldLabel>
          <Input
            id="vendor-pool-group"
            placeholder="optional free-form grouping label"
            {...form.register("poolGroup")}
          />
        </Field>

        <Field orientation="horizontal">
          <Controller
            control={form.control}
            name="enabled"
            render={({ field }) => <Switch checked={field.value} onCheckedChange={field.onChange} />}
          />
          <FieldLabel>Enabled</FieldLabel>
        </Field>
      </FieldGroup>

      {formError && <p className="text-destructive text-sm">{formError}</p>}
      {justCreatedLabel && !formError && (
        <p className="text-sm text-green-700 dark:text-green-400">Vendor &quot;{justCreatedLabel}&quot; created.</p>
      )}
      <Button type="submit" disabled={submitting}>
        {submitting ? "Adding..." : "Add vendor"}
      </Button>
    </form>
  );
}

import { z } from 'zod'

export const PublicOidcConfigSchema = z.object({
  enabled: z.string(),
  authority: z.string().default(''),
  clientId: z.string().default(''),
  roleClaimPath: z.string().default('groups'),
})

export type PublicOidcConfigDto = z.infer<typeof PublicOidcConfigSchema>

export const SetupStatusSchema = z.object({
  setupCompleted: z.boolean(),
  subnetConfigured: z.boolean(),
})

export type SetupStatusDto = z.infer<typeof SetupStatusSchema>

export const LoginResponseSchema = z.object({
  token: z.string().min(1),
  username: z.string().min(1),
  roles: z.array(z.string()),
  mustChangePassword: z.boolean().default(false),
})

export const DeviceSummarySchema = z.object({
  id: z.string().min(1),
  displayName: z.string(),
  deviceType: z.string().nullable().optional(),
  status: z.string().nullable().optional(),
})

export const PagedDevicesResponseSchema = z.object({
  items: z.array(DeviceSummarySchema),
  page: z.number().int().nonnegative(),
  size: z.number().int().positive(),
  total: z.number().int().nonnegative(),
})

export const FlappingDeviceSchema = z.object({
  deviceId: z.string(),
  displayName: z.string(),
  transitions24h: z.number().int().nonnegative(),
  currentStatus: z.string(),
})

export const SubsystemStatusSchema = z.object({
  database: z.string(),
  vault: z.string(),
  discoveryEnabled: z.boolean(),
})

export const NetworkHealthSummarySchema = z.object({
  visibleDeviceCount: z.number().int().nonnegative(),
  onlineCount: z.number().int().nonnegative(),
  offlineCount: z.number().int().nonnegative(),
  fleetUptimePercent: z.number(),
  flappingDevices: z.array(FlappingDeviceSchema),
  subsystems: SubsystemStatusSchema,
})

export type NetworkHealthSummaryDto = z.infer<typeof NetworkHealthSummarySchema>

export function parseApiResponse<T>(schema: z.ZodType<T>, data: unknown, context: string): T {
  const result = schema.safeParse(data)
  if (!result.success) {
    throw new Error(`Invalid API response for ${context}`)
  }
  return result.data
}

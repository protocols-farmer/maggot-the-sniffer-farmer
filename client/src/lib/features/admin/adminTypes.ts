//src/lib/features/admin/adminTypes.ts
import type { UserRole } from "../auth/authTypes";

export interface AdminUser {
  id: string;
  username: string;
  role: UserRole;
  has_system_ai_access: boolean;
  prefer_system_ai_key: boolean;
  created_at: string;
  updated_at: string;
}

export interface UpdateRoleRequest {
  targetUserId: string;
  newRole: UserRole;
}

export interface SystemSettings {
  is_maintenance: boolean;
  maintenance_message: string;
  allow_global_gemini: boolean;
  allow_global_claude: boolean;
}

export interface UpdateMaintenanceRequest {
  is_maintenance: boolean;
  maintenance_message: string;
  allow_global_gemini: boolean;
  allow_global_claude: boolean;
}

export interface AuditLog {
  id: string;
  admin_id: string | null;
  admin_username: string;
  action: string;
  details: string;
  created_at: string;
}

export interface SecurityBan {
  key: string;
  type: "IP" | "USERNAME" | "PAIR";
  target: string;
  targetIp?: string;
  targetUsername?: string;
  remainingSeconds: number;
}

export interface UpdateAiAccessRequest {
  targetUserId: string;
  hasAccess: boolean;
}

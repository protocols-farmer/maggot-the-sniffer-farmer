//src/lib/features/auth/authSchema.ts
import { z } from "zod";

const USERNAME_REGEX = /^[a-zA-Z0-9_]{3,20}$/;
const imageExtensions = /\.(jpeg|jpg|gif|png|webp)$/i;

export const loginSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, "Username must be at least 3 characters.")
    .max(20, "Username cannot exceed 20 characters.")
    .regex(
      USERNAME_REGEX,
      "Username can only contain letters, numbers, and underscores.",
    ),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters.")
    .max(50, "Password cannot exceed 50 characters."),
});

export const signupSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3, "Username must be at least 3 characters.")
      .max(20, "Username cannot exceed 20 characters.")
      .regex(
        USERNAME_REGEX,
        "Username can only contain letters, numbers, and underscores.",
      ),
    password: z
      .string()
      .min(8, "Password must be at least 8 characters.")
      .max(50, "Password cannot exceed 50 characters."),
    confirmPassword: z.string().min(1, "Please confirm your password."),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match.",
    path: ["confirmPassword"],
  });

export const updateSchema = z.object({
  username: z
    .string()
    .trim()
    .min(3, "Username must be at least 3 characters.")
    .max(20, "Username cannot exceed 20 characters.")
    .regex(
      USERNAME_REGEX,
      "Username can only contain letters, numbers, and underscores.",
    )
    .optional(),

  profileTitle: z
    .string()
    .max(100, "Profile title cannot exceed 100 characters.")
    .optional()
    .transform((val) => (!val || val.trim() === "" ? "Member" : val.trim())),

  avatarUrl: z
    .string()
    .max(2048, "Avatar URL cannot exceed 2048 characters.")
    .trim()
    .or(z.literal(""))
    .optional()
    .refine(
      (val) => {
        if (!val) return true;
        try {
          const parsed = new URL(val);
          return (
            parsed.protocol === "https:" &&
            imageExtensions.test(parsed.pathname)
          );
        } catch {
          return false;
        }
      },
      {
        message:
          "Please enter a valid HTTPS image URL ending in .jpg, .jpeg, .png, .gif, or .webp.",
      },
    ),

  geminiApiKey: z.string().trim().optional().or(z.literal("")),
  claudeApiKey: z.string().trim().optional().or(z.literal("")),
  preferSystemAiKey: z.boolean().optional(),
});

export const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1, "Current password is required."),
    newPassword: z
      .string()
      .min(8, "New password must be at least 8 characters.")
      .max(50, "New password cannot exceed 50 characters."),
    confirmPassword: z.string().min(1, "Please confirm your new password."),
  })
  .refine((data) => data.newPassword === data.confirmPassword, {
    message: "New passwords do not match.",
    path: ["confirmPassword"],
  });

//src/lib/api/baseQueryWithReauth.ts
import { fetchBaseQuery } from "@reduxjs/toolkit/query";
import type {
  BaseQueryFn,
  FetchArgs,
  FetchBaseQueryError,
} from "@reduxjs/toolkit/query";
import { Mutex } from "async-mutex";
import { setCredentials, logout } from "../features/auth/authSlice";
import type { RootState } from "../store";
import type { AuthResponse } from "../features/auth/authTypes";

const baseUrl = process.env.NEXT_PUBLIC_API_URL;

if (!baseUrl) {
  console.error("FATAL: NEXT_PUBLIC_API_URL is missing from .env.local");
}

const mutex = new Mutex();

// Two tabs (or React StrictMode in dev) can send the same refresh cookie at the same moment.
// The backend answers the loser with 409 REFRESH_RACE_RETRY. The winner's new cookie is already
// in the browser by the time we retry, so a short wait and a retry succeeds.
const REFRESH_RACE_RETRY_DELAY_MS = 300;
const REFRESH_RACE_MAX_RETRIES = 2;

const waitMs = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

const isRefreshRace = (error: FetchBaseQueryError | undefined) => {
  if (!error || error.status !== 409) return false;
  const data = error.data as { code?: string } | undefined;
  return data?.code === "REFRESH_RACE_RETRY";
};
const rawBaseQuery = fetchBaseQuery({
  baseUrl: baseUrl,
  credentials: "include",
  prepareHeaders: (headers, { getState }) => {
    const token = (getState() as RootState).auth.accessToken;
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    return headers;
  },
});

export const baseQueryWithReauth: BaseQueryFn<
  string | FetchArgs,
  unknown,
  FetchBaseQueryError
> = async (args, api, extraOptions) => {
  await mutex.waitForUnlock();

  let result = await rawBaseQuery(args, api, extraOptions);

  const requestUrl = typeof args === "string" ? args : args.url;
  if (requestUrl?.includes("/auth/refresh")) {
    let raceRetries = 0;
    while (
      isRefreshRace(result.error) &&
      raceRetries < REFRESH_RACE_MAX_RETRIES
    ) {
      raceRetries++;
      await waitMs(REFRESH_RACE_RETRY_DELAY_MS);
      result = await rawBaseQuery(args, api, extraOptions);
    }
  }
  if (result.error && result.error.status === 401) {
    const url = typeof args === "string" ? args : args.url;

    const isAuthRequest =
      url?.includes("/auth/login") || url?.includes("/auth/signup");

    if (isAuthRequest) {
      return result;
    }

    const isRefreshRequest = url?.includes("/auth/refresh");

    if (isRefreshRequest) {
      api.dispatch(logout());
      return result;
    }

    if (!mutex.isLocked()) {
      const release = await mutex.acquire();
      try {
        console.warn("Access token expired. Attempting silent refresh...");

        let refreshResult = await rawBaseQuery(
          { url: "/auth/refresh", method: "POST" },
          api,
          extraOptions,
        );

        let refreshRaceRetries = 0;
        while (
          isRefreshRace(refreshResult.error) &&
          refreshRaceRetries < REFRESH_RACE_MAX_RETRIES
        ) {
          refreshRaceRetries++;
          await waitMs(REFRESH_RACE_RETRY_DELAY_MS);
          refreshResult = await rawBaseQuery(
            { url: "/auth/refresh", method: "POST" },
            api,
            extraOptions,
          );
        }
        if (refreshResult.data) {
          console.log("Token rotated successfully. Retrying original request.");

          const authData = refreshResult.data as AuthResponse;
          api.dispatch(setCredentials(authData));

          result = await rawBaseQuery(args, api, extraOptions);
        } else {
          if (refreshResult.error?.status === 401) {
            console.warn(
              "Silent refresh rejected by the server (401) — logging out.",
            );
            api.dispatch(logout());
          } else {
            console.warn(
              "Silent refresh failed for a non-auth reason (network, server error or race). Keeping the session.",
              refreshResult.error,
            );
          }
          if (refreshResult.error) {
            result = { error: refreshResult.error };
          }
        }
      } finally {
        release();
      }
    } else {
      await mutex.waitForUnlock();

      result = await rawBaseQuery(args, api, extraOptions);
    }
  }

  return result;
};

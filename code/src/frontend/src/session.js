import { createContext, useContext } from "react";

// { authEnabled, user: { username, display_name, role } | null }. With login off (local single-user mode) user is null.
export const Session = createContext({ authEnabled: false, user: null });
export const useSession = () => useContext(Session);

const RANK = { viewer: 0, developer: 1, approver: 2, admin: 3 };
// In single-user mode everything is allowed; with login on the server enforces the same rule.
export const can = (s, role) => !s.authEnabled || (s.user && RANK[s.user.role] >= RANK[role]);

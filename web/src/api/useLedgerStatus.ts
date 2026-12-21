import { useQuery } from "@tanstack/react-query";
import { governanceStatus } from "../lib/dashboardStatus";
import { verificationStatus } from "../lib/ledger";
import { useGovernorStore } from "../store/useGovernorStore";
import { fetchHealth } from "./client";
import { adminKey } from "./queries";

export function useLedgerStatus(poll = false) {
  const baseUrl = useGovernorStore((s) => s.adminBaseUrl);
  const token = useGovernorStore((s) => s.adminToken);
  const epoch = useGovernorStore((s) => s.connectionEpoch);
  const streamStatus = useGovernorStore((s) => s.streamStatus);
  const streamSeq = useGovernorStore((s) => s.streamLastSeq);
  const report = useGovernorStore((s) => s.lastVerification);
  const checkedAt = useGovernorStore((s) => s.lastVerificationAt);
  const running = useGovernorStore((s) => s.verifying);
  const error = useGovernorStore((s) => s.verificationError);
  const verify = useGovernorStore((s) => s.verifyLedger);
  const query = useQuery({
    queryKey: adminKey("health", baseUrl, epoch),
    queryFn: ({ signal }) => fetchHealth({ baseUrl, token }, signal),
    staleTime: 45_000,
    refetchInterval: poll ? (streamStatus === "live" ? 30_000 : 10_000) : false,
    retry: false,
  });
  const health = query.data;
  const governance = governanceStatus(
    health,
    query.isError || query.isStale,
    streamStatus,
    streamSeq,
  );
  const head = health ? Math.max(health.last_seq, streamSeq ?? 0) : streamSeq;
  const status = verificationStatus(report, health, governance.current, running, error);
  return {
    health,
    governance,
    head,
    report,
    checkedAt,
    running,
    verify,
    status,
    error:
      error ??
      (status === "Failed" ? "Head hash or state root differs at the same sequence." : null),
  };
}

export type LedgerStatus = ReturnType<typeof useLedgerStatus>;

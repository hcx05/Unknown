import type { BoardPayload } from "../types";

interface AccessViewProps {
  data: BoardPayload;
  selectedHost: string;
}

export function AccessView({ data, selectedHost }: AccessViewProps) {
  const { access, topology, answers } = data;
  const creds = selectedHost
    ? access.creds.filter(
        (c) =>
          c.validOn.length === 0 ||
          c.validOn.some((v) => v.startsWith(`${selectedHost}:`)),
      )
    : access.creds;

  return (
    <div className="space-y-6">
      {/* Credentials */}
      <section className="glass-panel overflow-hidden rounded-2xl">
        <div className="flex flex-wrap items-baseline justify-between gap-3 border-b border-violet-200/12 px-6 py-4">
          <div>
            <h2 className="text-base font-bold tracking-tight text-violet-50">
              憑證清單（敏感內容預設遮蔽）
            </h2>
            <p className="mt-0.5 text-xs text-violet-300/65">
              本機唯讀看板絕不輸出明文密碼、雜湊或 Flag，僅顯示遮蔽摘要與有效範圍。
            </p>
          </div>
          <span className="font-mono text-xs tabular-nums text-violet-200/80">
            {creds.length} 組憑證
          </span>
        </div>

        {creds.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/12 bg-white/[0.06] text-violet-200/85">
                  <th className="w-12 px-6 py-3 font-semibold">#</th>
                  <th className="px-4 py-3 font-semibold">使用者</th>
                  <th className="px-4 py-3 font-semibold">類型</th>
                  <th className="px-4 py-3 font-semibold">遮蔽內容</th>
                  <th className="px-4 py-3 font-semibold">驗證可用於</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-violet-200/8">
                {creds.map((c) => (
                  <tr key={c.id} className="hover:bg-white/[0.07]">
                    <td className="px-6 py-3.5 font-mono tabular-nums text-violet-300/75">
                      {c.id}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-violet-50 whitespace-nowrap">
                      {c.who}
                    </td>
                    <td className="px-4 py-3.5 text-violet-200/80 whitespace-nowrap">
                      {c.kind}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-violet-200/90">
                      {c.secret || "—"}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-teal-200/90">
                      {c.validOn.length > 0 ? c.validOn.join(", ") : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="px-6 py-10 text-center text-sm text-violet-300/65">
            沒有符合目前條件的憑證紀錄。
          </p>
        )}
      </section>

      {/* Lateral Movement & Topology */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/10 pb-3">
            <h2 className="text-base font-bold tracking-tight text-violet-50">
              密碼重用與橫向移動
            </h2>
            <span className="text-xs text-violet-300/65">Lateral Analysis</span>
          </div>

          {access.sharedSecrets.length > 0 || access.multiHost.length > 0 ? (
            <ul className="mt-4 space-y-3 text-xs leading-relaxed text-violet-100/90">
              {access.sharedSecrets.map((grp, idx) => (
                <li key={`shared-${idx}`}>
                  <strong className="font-mono tabular-nums text-amber-300">
                    {grp.count}
                  </strong>{" "}
                  個帳號共用同一 {grp.kind}（
                  <code className="font-mono text-violet-200">
                    {grp.maskedSecret}
                  </code>
                  ）：{grp.users.join("、")}
                </li>
              ))}
              {access.multiHost.map((m) => (
                <li key={`multi-${m.id}`}>
                  <code className="font-mono text-violet-50">{m.who}</code>（#
                  {m.id}）在{" "}
                  <strong className="font-mono tabular-nums text-teal-300">
                    {m.hosts.length}
                  </strong>{" "}
                  台主機有效：
                  <span className="font-mono text-violet-200">
                    {m.hosts.join(", ")}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-4 text-sm text-violet-300/65">
              目前尚未偵測到密碼重用或跨主機橫向憑證。
            </p>
          )}
        </section>

        <section className="glass-panel rounded-2xl p-6">
          <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/10 pb-3">
            <h2 className="text-base font-bold tracking-tight text-violet-50">
              網段與樞紐跳板
            </h2>
            <span className="font-mono text-xs tabular-nums text-violet-300/65">
              {topology.length} 個網段
            </span>
          </div>

          {topology.length > 0 ? (
            <table className="mt-3 w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-violet-200/10 text-violet-300/70">
                  <th className="py-2 pr-3 font-semibold">網段</th>
                  <th className="py-2 pr-3 text-right font-semibold">主機</th>
                  <th className="py-2 font-semibold">到達方式</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-violet-200/8">
                {topology.map((seg) => (
                  <tr key={seg.network}>
                    <td className="py-2.5 pr-3 font-mono text-violet-100 whitespace-nowrap">
                      {seg.network}
                    </td>
                    <td className="py-2.5 pr-3 text-right font-mono tabular-nums text-violet-200">
                      {seg.hostCount}
                    </td>
                    <td className="py-2.5 text-violet-200/85">{seg.reach}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="mt-4 text-sm text-violet-300/65">
              目前為單一網段且尚未設定跳板樞紐。
            </p>
          )}
        </section>
      </div>

      {/* Questions & Flags */}
      {answers.length > 0 && (
        <section className="glass-panel overflow-hidden rounded-2xl">
          <div className="flex items-baseline justify-between gap-3 border-b border-violet-200/12 px-6 py-4">
            <h2 className="text-base font-bold tracking-tight text-violet-50">
              題目與 Flags（已遮蔽）
            </h2>
            <span className="font-mono text-xs tabular-nums text-violet-200/80">
              {answers.filter((a) => a.answered).length}/{answers.length}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-white/12 bg-white/[0.06] text-violet-200/85">
                  <th className="px-6 py-3 font-semibold">項目</th>
                  <th className="w-28 px-4 py-3 font-semibold">狀態</th>
                  <th className="px-4 py-3 font-semibold">遮蔽值</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-violet-200/8">
                {answers.map((row) => (
                  <tr key={row.label}>
                    <td className="px-6 py-3 font-medium text-violet-50">
                      {row.label}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={
                          row.answered
                            ? "font-semibold text-teal-300"
                            : "text-violet-300/60"
                        }
                      >
                        {row.answered ? "已作答" : "待作答"}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-violet-200/90">
                      {row.value ? row.value : <span className="italic text-violet-300/55">(未作答)</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

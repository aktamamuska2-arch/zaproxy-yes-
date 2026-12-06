"use client";

import React from "react";
import { AnimatePresence, motion } from "motion/react";
import { ZapProvider, useZap } from "./ZapContext";
import { TopBar } from "./TopBar";
import { SitesSidebar } from "./SitesSidebar";
import { QuickStartView } from "./QuickStartView";
import { HistoryView } from "./HistoryView";
import { AlertsView } from "./AlertsView";
import { ActiveScanView } from "./ActiveScanView";
import { PoliciesView } from "./PoliciesView";
import { BreakpointsView } from "./BreakpointsView";
import { ParamsSessionsView } from "./ParamsSessionsView";
import { ManualRequestModal } from "./ManualRequestModal";
import { ReportExportModal } from "./ReportExportModal";
import { ConsentGateModal } from "./ConsentGateModal";

function WorkbenchShell() {
  const { activeTab } = useZap();

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden bg-slate-50 dark:bg-slate-950">
      <TopBar />

      <div className="flex-1 flex min-h-0 overflow-hidden">
        <SitesSidebar />

        <main className="flex-1 min-w-0 overflow-y-auto">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -4 }}
              transition={{ duration: 0.14 }}
              className="h-full"
            >
              {activeTab === "quickstart" && <QuickStartView />}
              {activeTab === "history" && <HistoryView />}
              {activeTab === "alerts" && <AlertsView />}
              {activeTab === "ascan" && <ActiveScanView />}
              {activeTab === "policies" && <PoliciesView />}
              {activeTab === "breakpoints" && <BreakpointsView />}
              {activeTab === "params" && <ParamsSessionsView />}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>

      <ManualRequestModal />
      <ReportExportModal />
      <ConsentGateModal />
    </div>
  );
}

export function ZapWorkbench() {
  return (
    <ZapProvider>
      <WorkbenchShell />
    </ZapProvider>
  );
}

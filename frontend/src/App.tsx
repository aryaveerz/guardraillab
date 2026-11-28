import React, { lazy, Suspense } from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";

// LandingPage stays eager -- instant first paint, no flash on cold load
import { LandingPage } from "./pages/LandingPage";

// All other pages are code-split to keep the initial bundle small
const ScanPage = lazy(() =>
  import("./pages/ScanPage").then((m) => ({ default: m.ScanPage }))
);
const LiveRunPage = lazy(() =>
  import("./pages/LiveRunPage").then((m) => ({ default: m.LiveRunPage }))
);
const ResultsPage = lazy(() =>
  import("./pages/ResultsPage").then((m) => ({ default: m.ResultsPage }))
);
const PlaygroundPage = lazy(() =>
  import("./pages/PlaygroundPage").then((m) => ({ default: m.PlaygroundPage }))
);
const HistoryPage = lazy(() =>
  import("./pages/HistoryPage").then((m) => ({ default: m.HistoryPage }))
);
const NotFoundPage = lazy(() =>
  import("./pages/NotFoundPage").then((m) => ({ default: m.NotFoundPage }))
);

/** Minimal in-line loading indicator shown while a lazy chunk fetches. */
function PageLoader() {
  return (
    <div className="flex items-center justify-center h-screen bg-background">
      <div className="flex flex-col items-center gap-3">
        <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary" />
        <p className="text-sm text-muted-foreground animate-pulse">Loading...</p>
      </div>
    </div>
  );
}

export function App() {
  return (
    <BrowserRouter>
      {/*
       * Suspense boundary wraps all routes so that lazy-loaded page chunks
       * show the PageLoader spinner while their JS chunk is fetching.
       * LandingPage (eager) renders immediately with no delay.
       */}
      <Suspense fallback={<PageLoader />}>
        <Routes>
          {/* Clean URL Routes - no /app prefix */}
          <Route path="/" element={<LandingPage />} />
          <Route path="/scan" element={<ScanPage />} />
          <Route path="/run/:runId" element={<LiveRunPage />} />
          <Route path="/results/:runId" element={<ResultsPage />} />
          <Route path="/playground" element={<PlaygroundPage />} />
          <Route path="/history" element={<HistoryPage />} />

          {/* Legacy /app/* redirects for any bookmarked links */}
          <Route path="/app" element={<Navigate to="/scan" replace />} />
          <Route path="/app/scan" element={<Navigate to="/scan" replace />} />
          <Route path="/app/playground" element={<Navigate to="/playground" replace />} />
          <Route path="/app/history" element={<Navigate to="/history" replace />} />
          <Route path="/app/run/:runId" element={<Navigate to="/run/:runId" replace />} />
          <Route path="/app/results/:runId" element={<Navigate to="/results/:runId" replace />} />

          {/* 404 Catch-All */}
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}

"use client";
import { useEffect, useRef } from "react";
import { Alert, Skeleton } from "@heroui/react";
import { Shell, PageHeader, Content } from "../../components/shell";
import { PopupToast } from "../../components/toast";
import { useAuth } from "../../components/auth";
import { useCapability } from "../../components/rbac";
import { useSettingsResource } from "../../lib/settings-resource";
import { useSettingsNavigation } from "../../lib/settings-navigation";
import { useTrivySettings } from "../../lib/settings-trivy";
import { useSettingsMirrors } from "../../lib/settings-mirrors";
import { usePostureSettings } from "../../lib/settings-posture";
import { useScanControls } from "../../lib/settings-scan-controls";
import { useSettingsDanger } from "../../lib/settings-danger";
import { renderSettingsCompactNav, renderSettingsRail } from "../../components/settings/navigation";
import { renderAutomationSections } from "../../components/settings/automation";
import { renderScanBehaviorSection } from "../../components/settings/scan-behavior";
import { renderTrivySection } from "../../components/settings/trivy-section";
import { renderDeepToolsSection } from "../../components/settings/deep-tools";
import { renderMirrorSection } from "../../components/settings/mirror-section";
import { renderPlatformSections } from "../../components/settings/platform-section";
import { renderDangerSection, renderSettingsDangerDialog } from "../../components/settings/danger-section";
import { AiFeatureSettings } from "../../components/ai-feature-settings";

export { Toggle } from "../../components/settings/toggle";
export { SECTIONS, resolveScroller, isAtBottom, pickActiveSection } from "../../lib/settings-navigation";
export { readSettingsMap } from "../../lib/settings-resource";

export default function SettingsPage() {
  const auth = useAuth();
  const manageSettings = useCapability("manage_settings", "rewrites the platform settings this console owns, fleet-wide");
  const previewAutoRemediation = useCapability("preview_auto_remediation", "lists the remediation tasks auto-remediation WOULD create, without creating them");
  const triggerScan = useCapability("trigger_scan", "makes every enrolled host run a vulnerability scan now");

  useEffect(() => { auth.load(); }, []);

  const resource = useSettingsResource({
    allowed: manageSettings.allowed,
    roleLabel: manageSettings.role,
    needs: manageSettings.needs,
  });
  const scrollRootRef = useRef<HTMLDivElement | null>(null);
  const navigation = useSettingsNavigation(resource.loading, scrollRootRef);
  const trivy = useTrivySettings({ resource, needs: manageSettings.needs });
  const mirrors = useSettingsMirrors();
  useEffect(() => { mirrors.loadMirrors(); }, [mirrors.loadMirrors]);
  const posture = usePostureSettings(manageSettings.needs);
  const scan = useScanControls({ resource, preview: previewAutoRemediation, trigger: triggerScan });
  const danger = useSettingsDanger({ resource, allowed: manageSettings.allowed, needs: manageSettings.needs });

  return (
    <Shell active="/settings">
      <PageHeader title="Settings" subtitle="Platform configuration — global switches, scan behavior, integrations" />
      <PopupToast message={resource.notice?.message ?? null} status={resource.notice?.status} onClose={() => resource.setNotice(null)} />
      <Content>
        {resource.loading ? (
          <div className="space-y-4"><Skeleton className="h-20" /><Skeleton className="h-20" /><Skeleton className="h-20" /></div>
        ) : (
          <div className="xl:flex xl:items-start xl:gap-8">
            {renderSettingsRail(navigation.activeSection, navigation.scrollToSection)}
            <div ref={scrollRootRef} className="min-w-0 flex-1 space-y-5 max-w-3xl">
              {renderSettingsCompactNav(navigation.activeSection, navigation.scrollToSection)}
              {resource.readState === "failed" && (
                <Alert status="danger"><Alert.Indicator /><Alert.Content><Alert.Description className="text-xs">The server did not answer the settings read, so every switch below is UNKNOWN and disabled — not set. No setting is claimed until it has been read; retry or check the API on :3001.</Alert.Description></Alert.Content></Alert>
              )}
              {renderAutomationSections({ resource, scan, preview: previewAutoRemediation, manageSettings })}
              <div id="scanning" className="scroll-mt-4 space-y-5">
                {renderScanBehaviorSection({ resource, scan, manageSettings, triggerScan })}
                {renderTrivySection({ resource, trivy, manageSettings })}
                {renderDeepToolsSection({ posture, manageSettings })}
              </div>
              {renderMirrorSection({ resource, mirrors, manageSettings })}
              {renderPlatformSections()}
              {/* AI Assistant — remains available when the floating bubble is disabled. */}
              <div id="ai-assistant" className="scroll-mt-4 space-y-5">
                <AiFeatureSettings />
              </div>
              {renderDangerSection({ manageSettings, danger })}
            </div>
          </div>
        )}
        {renderSettingsDangerDialog(danger)}
      </Content>
    </Shell>
  );
}

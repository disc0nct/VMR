import type { ReactNode } from "react";
import {
  Calendar,
  Card,
  DateField,
  DatePicker,
  Label,
  ListBox,
  SearchField,
  Select,
  Slider,
  Switch,
  Tabs,
} from "@heroui/react";
import { parseDate } from "@internationalized/date";
import { LayoutGrid } from "lucide-react";
import { FaBan, FaCheckCircle, FaExclamationTriangle, FaHourglassHalf, FaQuestionCircle, FaShieldAlt, FaTimesCircle } from "react-icons/fa";
import type { IconType } from "react-icons";
import { humanStatus } from "../format";
import { RefreshButton } from "../ui";
import { FINDING_STATUS_ALL, FINDING_STATUS_TABS } from "../../lib/finding-status";
import type { FindingsQueryModel } from "../../lib/findings-query";

const STATUS_TAB_ICONS: Record<string, IconType> = {
  open: FaHourglassHalf,
  triaged: FaQuestionCircle,
  remediation_approved: FaShieldAlt,
  in_progress: FaHourglassHalf,
  verified_fixed: FaCheckCircle,
  failed: FaBan,
  dismissed: FaTimesCircle,
  false_positive: FaExclamationTriangle,
  risk_accepted: FaShieldAlt,
};

const labelClass = "block text-2xs font-mono uppercase tracking-wide text-text-muted mb-1";

export function renderFindingsFilterBar(query: FindingsQueryModel): ReactNode {
  const datePicker = (label: string, ariaLabel: string, value: string, onChange: (value: string) => void) => (
    <div className="date-field-col">
      <label className={labelClass}>{label}</label>
      <DatePicker aria-label={ariaLabel} className="w-full" value={value ? parseDate(value) : null} onChange={(next) => onChange(next ? next.toString() : "")}>
        <DateField.Group fullWidth className="rounded-md border border-border-default bg-[var(--bg-input)] px-2.5">
          <DateField.Input>{(segment) => <DateField.Segment segment={segment} />}</DateField.Input>
          <DateField.Suffix><DatePicker.Trigger><DatePicker.TriggerIndicator /></DatePicker.Trigger></DateField.Suffix>
        </DateField.Group>
        <DatePicker.Popover>
          <Calendar aria-label={ariaLabel}>
            <Calendar.Header>
              <Calendar.YearPickerTrigger><Calendar.YearPickerTriggerHeading /><Calendar.YearPickerTriggerIndicator /></Calendar.YearPickerTrigger>
              <Calendar.NavButton slot="previous" /><Calendar.NavButton slot="next" />
            </Calendar.Header>
            <Calendar.Grid>
              <Calendar.GridHeader>{(day) => <Calendar.HeaderCell>{day}</Calendar.HeaderCell>}</Calendar.GridHeader>
              <Calendar.GridBody>{(date) => <Calendar.Cell date={date} />}</Calendar.GridBody>
            </Calendar.Grid>
          </Calendar>
        </DatePicker.Popover>
      </DatePicker>
    </div>
  );

  return (
    <>
      {!query.riskWindow.satisfiable && (
        <div role="status" data-testid="findings-impossible-risk" className="mb-3 border border-vermilion/40 rounded p-2.5 bg-vermilion/10 mono text-2xs text-vermilion">
          Impossible filter: risk min {query.riskWindow.min} and severity {query.severityFilter} (max {Math.floor(query.riskWindow.max ?? 0)}) cannot both
          match - no request was sent. Lower the risk minimum or widen the severity.
        </div>
      )}
      <Card>
        <Card.Header className="flex flex-row flex-wrap items-center justify-between gap-3 px-4 pt-3 pb-2">
          <Card.Title className="text-xs font-semibold text-text-primary uppercase tracking-wide">Filters</Card.Title>
          <div className="flex items-center gap-2">
            <span className="mono text-2xs text-text-muted">KEV first · risk desc · SLA asc</span>
            <RefreshButton loading={query.refreshing} onPress={() => query.ensurePage(query.page, true, true)} />
          </div>
        </Card.Header>
        <Card.Content className="p-3">
          <div className="vmr-filter-row flex flex-wrap gap-x-4 gap-y-3 items-start">
            <div className="flex-1 min-w-[180px]">
              <SearchField value={query.search.draft} onChange={(value) => { query.lockScroll(); query.search.setDraft(value); }} name="q">
                <Label className={labelClass}>Search CVE</Label>
                <SearchField.Group>
                  <SearchField.SearchIcon />
                  <SearchField.Input placeholder="CVE ID, keyword, or pkg:<name>" className="mono text-xs" />
                  <SearchField.ClearButton />
                </SearchField.Group>
              </SearchField>
            </div>
            <div className="min-w-[140px]">
              <Select
                value={query.filters.group || "__all"}
                onChange={(value) => {
                  const key = value == null ? "" : String(value);
                  query.setFilters((prev) => ({ ...prev, group: key === "__all" ? "" : key }));
                }}
                placeholder="All groups"
              >
                <Label className={labelClass}>Group</Label>
                <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
                <Select.Popover><ListBox>
                  <ListBox.Item id="__all" textValue="All groups">All groups<ListBox.ItemIndicator /></ListBox.Item>
                  {query.groups.map((group) => <ListBox.Item key={group} id={group} textValue={group}>{group}<ListBox.ItemIndicator /></ListBox.Item>)}
                  {!query.groups.length && <ListBox.Item id="servers" textValue="servers">servers<ListBox.ItemIndicator /></ListBox.Item>}
                  {!query.groups.length && <ListBox.Item id="workstations" textValue="workstations">workstations<ListBox.ItemIndicator /></ListBox.Item>}
                  {!query.groups.length && <ListBox.Item id="default" textValue="default">default<ListBox.ItemIndicator /></ListBox.Item>}
                </ListBox></Select.Popover>
              </Select>
            </div>
            <div className="min-w-[160px]">
              <Select
                value={query.deviceFilter || "__all"}
                onChange={(value) => {
                  const key = value == null ? "" : String(value);
                  query.setDeviceFilter(key === "__all" ? "" : key);
                }}
                placeholder="All devices"
              >
                <Label className={labelClass}>Device</Label>
                <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
                <Select.Popover><ListBox>
                  <ListBox.Item id="__all" textValue="All devices">All devices<ListBox.ItemIndicator /></ListBox.Item>
                  {query.devices.map((device: any) => (
                    <ListBox.Item key={device.id} id={String(device.id)} textValue={device.hostname || device.id}>{device.hostname || device.id}<ListBox.ItemIndicator /></ListBox.Item>
                  ))}
                </ListBox></Select.Popover>
              </Select>
            </div>
            <div className="min-w-[140px]">
              <Select value={query.severityFilter} onChange={(value) => query.setSeverityFilter(value == null ? "All" : String(value))} placeholder="All">
                <Label className={labelClass}>Severity</Label>
                <Select.Trigger><Select.Value /><Select.Indicator /></Select.Trigger>
                <Select.Popover><ListBox>
                  <ListBox.Item id="All" textValue="All">All<ListBox.ItemIndicator /></ListBox.Item>
                  <ListBox.Item id="Critical" textValue="Critical (≥90)">Critical (≥90)<ListBox.ItemIndicator /></ListBox.Item>
                  <ListBox.Item id="High" textValue="High (70–89)">High (70–89)<ListBox.ItemIndicator /></ListBox.Item>
                  <ListBox.Item id="Medium" textValue="Medium (40–69)">Medium (40–69)<ListBox.ItemIndicator /></ListBox.Item>
                  <ListBox.Item id="Low" textValue="Low (<40)">{"Low (<40)"}<ListBox.ItemIndicator /></ListBox.Item>
                </ListBox></Select.Popover>
              </Select>
            </div>
            <div className="flex items-start gap-x-4">
              {datePicker("FirstSeen from", "First seen from", query.dateFrom, query.setDateFrom)}
              {datePicker("FirstSeen to", "First seen to", query.dateTo, query.setDateTo)}
            </div>
            <div className="flex min-w-0 max-w-full flex-col gap-1">
              <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">Status</span>
              <div className="min-w-0 max-w-full overflow-x-auto overscroll-x-contain" role="group" aria-label="Status filter" tabIndex={0}>
                <Tabs
                  selectedKey={query.filters.status === FINDING_STATUS_ALL ? FINDING_STATUS_ALL : query.filters.status.toLowerCase()}
                  onSelectionChange={(key) => query.setFilters((prev) => ({ ...prev, status: String(key) }))}
                >
                  <Tabs.ListContainer><Tabs.List aria-label="Status">
                    <Tabs.Tab key={FINDING_STATUS_ALL} id={FINDING_STATUS_ALL} className="capitalize mono text-xs whitespace-nowrap">
                      <span className="flex items-center gap-1"><LayoutGrid size={12} className="shrink-0" aria-hidden="true" />{humanStatus(FINDING_STATUS_ALL)}</span><Tabs.Indicator />
                    </Tabs.Tab>
                    {FINDING_STATUS_TABS.map((tab) => {
                      const Icon = STATUS_TAB_ICONS[tab];
                      return (
                        <Tabs.Tab key={tab} id={tab} className="capitalize mono text-xs whitespace-nowrap">
                          <span className="flex items-center gap-1">{Icon ? <Icon className="shrink-0 mr-1 text-base" aria-hidden="true" /> : null}{humanStatus(tab)}</span><Tabs.Indicator />
                        </Tabs.Tab>
                      );
                    })}
                  </Tabs.List></Tabs.ListContainer>
                  {/* Each tab advertises aria-controls; the panel must exist or
                      axe reports an invalid ARIA reference. */}
                  <Tabs.Panel id={FINDING_STATUS_ALL}>{null}</Tabs.Panel>
                  {FINDING_STATUS_TABS.map((tab) => <Tabs.Panel key={tab} id={tab}>{null}</Tabs.Panel>)}
                </Tabs>
              </div>
            </div>
            <div className="ml-auto min-w-[160px]">
              <label className={labelClass}>Risk min: {query.filters.riskMin}</label>
              <Slider
                aria-label="Risk min" minValue={0} maxValue={100} step={1} value={query.filters.riskMin}
                onChange={(value) => query.setFilters((prev) => ({ ...prev, riskMin: Array.isArray(value) ? value[0] : value }))}
                className="w-full"
              >
                <Slider.Track><Slider.Fill /><Slider.Thumb /></Slider.Track>
              </Slider>
              <div className="flex justify-between mono text-2xs text-text-muted"><span>0</span><span>100</span></div>
              <div data-testid="findings-effective-risk" className={query.riskWindow.satisfiable ? "mono text-2xs text-text-muted" : "mono text-2xs text-vermilion"}>{query.riskWindow.label}</div>
            </div>
            <div className="flex flex-col gap-1">
              <span className="block text-2xs font-mono uppercase tracking-wide text-text-muted">KEV only</span>
              <div className="relative -top-2 flex h-10 items-center">
                <Switch isSelected={query.filters.kev} onChange={(value) => query.setFilters((prev) => ({ ...prev, kev: value }))} aria-label="Toggle KEV filter" size="sm">
                  <Switch.Content><Switch.Control><Switch.Thumb /></Switch.Control></Switch.Content>
                </Switch>
              </div>
            </div>
          </div>
        </Card.Content>
      </Card>
    </>
  );
}

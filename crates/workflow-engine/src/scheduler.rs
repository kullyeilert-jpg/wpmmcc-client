//! REQ-44: Persistent workflow cron scheduler with timezone & DST calculation, misfire policies
//! (`catchup_once` / `skip`), concurrency policies (`queue` / `skip` / `reject`), manual run
//! reuse without shifting `next_run_at`, and durable restart recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Datelike, Duration, FixedOffset, NaiveDate, NaiveDateTime, Timelike, Utc, Weekday};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Parsed 5-field standard cron expression (`min hour dom month dow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    pub raw: String,
    pub minutes: BTreeSet<u32>,
    pub hours: BTreeSet<u32>,
    pub days_of_month: BTreeSet<u32>,
    pub months: BTreeSet<u32>,
    pub days_of_week: BTreeSet<u32>,
}

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            return Err(format!(
                "无效的 5 段 Cron 表达式 `{expr}`（须为：分 时 日 月 周）"
            ));
        }
        let minutes = parse_cron_field(parts[0], 0, 59, false)?;
        let hours = parse_cron_field(parts[1], 0, 23, false)?;
        let days_of_month = parse_cron_field(parts[2], 1, 31, false)?;
        let months = parse_cron_field(parts[3], 1, 12, false)?;
        let days_of_week = parse_cron_field(parts[4], 0, 6, true)?;
        Ok(Self {
            raw: expr.trim().to_string(),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
        })
    }

    pub fn matches_local(&self, local_dt: NaiveDateTime) -> bool {
        let dow = match local_dt.weekday() {
            Weekday::Sun => 0,
            Weekday::Mon => 1,
            Weekday::Tue => 2,
            Weekday::Wed => 3,
            Weekday::Thu => 4,
            Weekday::Fri => 5,
            Weekday::Sat => 6,
        };
        self.minutes.contains(&local_dt.minute())
            && self.hours.contains(&local_dt.hour())
            && self.days_of_month.contains(&local_dt.day())
            && self.months.contains(&local_dt.month())
            && self.days_of_week.contains(&dow)
    }
}

fn parse_cron_field(field: &str, min: u32, max: u32, map_seven_to_zero: bool) -> Result<BTreeSet<u32>, String> {
    let mut out = BTreeSet::new();
    for part in field.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err(format!("Cron 字段包含空项: `{field}`"));
        }
        let (range_part, step) = match p.split_once('/') {
            Some((r, s)) => {
                let st = s
                    .parse::<u32>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("Cron 步长非法: `{p}`"))?;
                (r, st)
            }
            None => (p, 1),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let mut sa = a
                .parse::<u32>()
                .map_err(|_| format!("Cron 起始值非法: `{p}`"))?;
            let mut sb = b
                .parse::<u32>()
                .map_err(|_| format!("Cron 结束值非法: `{p}`"))?;
            if map_seven_to_zero {
                if sa == 7 { sa = 0; }
                if sb == 7 { sb = 0; }
            }
            if sa < min || sb > max || sa > sb {
                return Err(format!("Cron 范围越界: `{p}`（允许 {min}..={max}）"));
            }
            (sa, sb)
        } else {
            let mut v = range_part
                .parse::<u32>()
                .map_err(|_| format!("Cron 数值非法: `{p}`"))?;
            if map_seven_to_zero && v == 7 {
                v = 0;
            }
            if v < min || v > max {
                return Err(format!("Cron 数值越界: `{p}`（允许 {min}..={max}）"));
            }
            (v, if p.contains('/') { max } else { v })
        };
        let mut cur = start;
        while cur <= end {
            out.insert(cur);
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    if out.is_empty() {
        return Err(format!("Cron 字段未产生任何匹配值: `{field}`"));
    }
    Ok(out)
}

/// Timezone representation supporting UTC, fixed offsets, non-DST IANA zones, and DST-observing
/// US/EU IANA zones (`REQ-44` #2). Unknown/invalid timezones are explicitly rejected!
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleTimezone {
    FixedSeconds(i32),
    UsDst { std_offset_secs: i32, dst_offset_secs: i32 },
    EuDst { std_offset_secs: i32, dst_offset_secs: i32 },
}

impl ScheduleTimezone {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let tz = raw.trim();
        if tz.is_empty() {
            return Err("时区不能为空".to_string());
        }
        match tz {
            "UTC" | "Etc/UTC" | "GMT" => return Ok(Self::FixedSeconds(0)),
            "Asia/Shanghai" | "Asia/Singapore" | "Asia/Taipei" | "Asia/Hong_Kong" => {
                return Ok(Self::FixedSeconds(8 * 3600));
            }
            "Asia/Tokyo" | "Asia/Seoul" => return Ok(Self::FixedSeconds(9 * 3600)),
            "Asia/Kolkata" => return Ok(Self::FixedSeconds(5 * 3600 + 1800)),
            "America/New_York" | "US/Eastern" => {
                return Ok(Self::UsDst {
                    std_offset_secs: -5 * 3600,
                    dst_offset_secs: -4 * 3600,
                });
            }
            "America/Chicago" | "US/Central" => {
                return Ok(Self::UsDst {
                    std_offset_secs: -6 * 3600,
                    dst_offset_secs: -5 * 3600,
                });
            }
            "America/Los_Angeles" | "US/Pacific" => {
                return Ok(Self::UsDst {
                    std_offset_secs: -8 * 3600,
                    dst_offset_secs: -7 * 3600,
                });
            }
            "Europe/London" => {
                return Ok(Self::EuDst {
                    std_offset_secs: 0,
                    dst_offset_secs: 3600,
                });
            }
            "Europe/Berlin" | "Europe/Paris" => {
                return Ok(Self::EuDst {
                    std_offset_secs: 3600,
                    dst_offset_secs: 2 * 3600,
                });
            }
            _ => {}
        }

        // Fixed offset format `+HH:MM` or `-HH:MM`
        if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && &tz[3..4] == ":" {
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            let hh = tz[1..3]
                .parse::<i32>()
                .map_err(|_| format!("非法时区偏移 `{tz}`"))?;
            let mm = tz[4..6]
                .parse::<i32>()
                .map_err(|_| format!("非法时区偏移 `{tz}`"))?;
            if hh <= 14 && mm < 60 {
                return Ok(Self::FixedSeconds(sign * (hh * 3600 + mm * 60)));
            }
        }

        Err(format!("不支持或非法的时区标识 `{tz}`"))
    }

    pub fn offset_at_utc(&self, utc: DateTime<Utc>) -> FixedOffset {
        let secs = match *self {
            Self::FixedSeconds(s) => s,
            Self::UsDst {
                std_offset_secs,
                dst_offset_secs,
            } => {
                if is_us_dst_at_utc(utc, std_offset_secs) {
                    dst_offset_secs
                } else {
                    std_offset_secs
                }
            }
            Self::EuDst {
                std_offset_secs,
                dst_offset_secs,
            } => {
                if is_eu_dst_at_utc(utc) {
                    dst_offset_secs
                } else {
                    std_offset_secs
                }
            }
        };
        FixedOffset::east_opt(secs).unwrap_or_else(|| FixedOffset::east_opt(0).unwrap())
    }

    pub fn to_local_naive(&self, utc: DateTime<Utc>) -> NaiveDateTime {
        utc.with_timezone(&self.offset_at_utc(utc)).naive_local()
    }
}

fn nth_sunday_of_month(year: i32, month: u32, nth: u32) -> NaiveDate {
    let first = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
    let offset_to_sun = (7 - first.weekday().num_days_from_sunday()) % 7;
    let day = 1 + offset_to_sun + (nth - 1) * 7;
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

fn last_sunday_of_month(year: i32, month: u32) -> NaiveDate {
    let next_month_first = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1).unwrap()
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1).unwrap()
    };
    let last_day = next_month_first - Duration::days(1);
    let back = last_day.weekday().num_days_from_sunday();
    last_day - Duration::days(back as i64)
}

fn is_us_dst_at_utc(utc: DateTime<Utc>, std_offset_secs: i32) -> bool {
    let year = utc.year();
    // 2nd Sunday of March at 02:00 local standard time
    let start_local = nth_sunday_of_month(year, 3, 2).and_hms_opt(2, 0, 0).unwrap();
    let start_utc = DateTime::<Utc>::from_naive_utc_and_offset(
        start_local - Duration::seconds(std_offset_secs as i64),
        Utc,
    );
    // 1st Sunday of November at 02:00 local DST time (= 01:00 standard time)
    let end_local = nth_sunday_of_month(year, 11, 1).and_hms_opt(1, 0, 0).unwrap();
    let end_utc = DateTime::<Utc>::from_naive_utc_and_offset(
        end_local - Duration::seconds(std_offset_secs as i64),
        Utc,
    );
    utc >= start_utc && utc < end_utc
}

fn is_eu_dst_at_utc(utc: DateTime<Utc>) -> bool {
    let year = utc.year();
    // Last Sunday of March 01:00 UTC -> Last Sunday of October 01:00 UTC
    let start_utc = DateTime::<Utc>::from_naive_utc_and_offset(
        last_sunday_of_month(year, 3).and_hms_opt(1, 0, 0).unwrap(),
        Utc,
    );
    let end_utc = DateTime::<Utc>::from_naive_utc_and_offset(
        last_sunday_of_month(year, 10).and_hms_opt(1, 0, 0).unwrap(),
        Utc,
    );
    utc >= start_utc && utc < end_utc
}

/// Compute the earliest UTC instant strictly AFTER `after_utc` matching `cron` in `tz`.
pub fn next_fire_after_utc(
    cron: &CronSchedule,
    tz: &ScheduleTimezone,
    after_utc: DateTime<Utc>,
) -> Result<DateTime<Utc>, String> {
    // Advance to the start of the next whole minute strictly after `after_utc`
    let base_secs = after_utc.timestamp();
    let next_minute_secs = (base_secs / 60 + 1) * 60;
    let mut cur = DateTime::<Utc>::from_timestamp(next_minute_secs, 0)
        .ok_or_else(|| "无法计算下一次触发时间".to_string())?;
    // Search up to 366 days (527,040 minutes) — fast in practice (<1ms for typical schedules)
    for _ in 0..527_040 {
        let local_dt = tz.to_local_naive(cur);
        if cron.matches_local(local_dt) {
            return Ok(cur);
        }
        cur += Duration::minutes(1);
    }
    Err(format!(
        "Cron 表达式 `{}` 在未来一年内没有匹配触发点",
        cron.raw
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MisfirePolicy {
    CatchupOnce,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConcurrencyPolicy {
    Queue,
    Skip,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedWorkflowSlot {
    pub slot_rfc3339: String,
    pub trigger_source: String,
    pub enqueued_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledWorkflowRunRecord {
    pub run_id: String,
    pub schedule_id: String,
    pub workflow_id: String,
    pub workflow_revision: String,
    pub project_id: String,
    pub trigger_source: String,
    pub scheduled_slot_rfc3339: Option<String>,
    /// `"queued"` | `"running"` | `"succeeded"` | `"failed"` | `"cancelled"` | `"interrupted"`
    pub status: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistentWorkflowSchedule {
    pub schedule_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub workflow_id: String,
    pub workflow_revision: String,
    pub cron_expr: String,
    pub timezone: String,
    pub misfire_policy: MisfirePolicy,
    pub concurrency_policy: ConcurrencyPolicy,
    pub enabled: bool,
    pub next_run_at: String,
    pub last_fired_slot: Option<String>,
    #[serde(default)]
    pub active_run_ids: Vec<String>,
    #[serde(default)]
    pub queued_slots: Vec<QueuedWorkflowSlot>,
    #[serde(default)]
    pub skipped_misfire_count: u64,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduleDispatchDecision {
    ExecuteNow {
        schedule_id: String,
        workflow_id: String,
        workflow_revision: String,
        project_id: String,
        run_id: String,
        trigger_source: String,
        scheduled_slot_rfc3339: Option<String>,
    },
    Queued {
        schedule_id: String,
        queue_depth: usize,
        scheduled_slot_rfc3339: Option<String>,
    },
    SkippedConcurrent {
        schedule_id: String,
    },
    RejectedConcurrent {
        schedule_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedSchedulerState {
    schema_version: u32,
    schedules: BTreeMap<String, PersistentWorkflowSchedule>,
    runs: Vec<ScheduledWorkflowRunRecord>,
}

/// Durable workflow cron scheduler persisted atomically on disk (`REQ-44`).
pub struct PersistentWorkflowScheduler {
    store_path: PathBuf,
    state: PersistedSchedulerState,
}

impl PersistentWorkflowScheduler {
    pub fn load(store_path: PathBuf) -> Result<Self, String> {
        let state = if store_path.is_file() {
            let raw = fs::read_to_string(&store_path)
                .map_err(|e| format!("读取定时工作流调度存储失败: {e}"))?;
            serde_json::from_str::<PersistedSchedulerState>(&raw)
                .map_err(|e| format!("定时工作流调度存储已损坏: {e}"))?
        } else {
            PersistedSchedulerState {
                schema_version: 1,
                schedules: BTreeMap::new(),
                runs: Vec::new(),
            }
        };
        Ok(Self { store_path, state })
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(parent) = self.store_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建调度存储目录失败: {e}"))?;
        }
        let body = serde_json::to_vec_pretty(&self.state)
            .map_err(|e| format!("序列化调度状态失败: {e}"))?;
        let tmp = self.store_path.with_extension(format!("tmp-{}", Uuid::new_v4().simple()));
        fs::write(&tmp, &body).map_err(|e| format!("写入临时调度文件失败: {e}"))?;
        fs::rename(&tmp, &self.store_path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("原子落盘调度状态失败: {e}")
        })
    }

    pub fn list_schedules(&self) -> Vec<PersistentWorkflowSchedule> {
        self.state.schedules.values().cloned().collect()
    }

    pub fn get_schedule(&self, schedule_id: &str) -> Option<&PersistentWorkflowSchedule> {
        self.state.schedules.get(schedule_id)
    }

    pub fn list_runs(&self, schedule_id: Option<&str>) -> Vec<ScheduledWorkflowRunRecord> {
        self.state
            .runs
            .iter()
            .filter(|r| schedule_id.is_none_or(|id| r.schedule_id == id))
            .cloned()
            .collect()
    }

    /// Create or update a persistent cron schedule after strictly validating cron syntax & timezone.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_schedule(
        &mut self,
        schedule_id: String,
        workspace_id: String,
        project_id: String,
        workflow_id: String,
        workflow_revision: String,
        cron_expr: &str,
        timezone: &str,
        misfire_policy: MisfirePolicy,
        concurrency_policy: ConcurrencyPolicy,
        enabled: bool,
        now_utc: DateTime<Utc>,
    ) -> Result<PersistentWorkflowSchedule, String> {
        let cron = CronSchedule::parse(cron_expr)?;
        let tz = ScheduleTimezone::parse(timezone)?;
        let next_dt = next_fire_after_utc(&cron, &tz, now_utc)?;
        let prev = self.state.schedules.get(&schedule_id).cloned();
        let next_run_at = match &prev {
            Some(p)
                if p.cron_expr == cron.raw
                    && p.timezone == timezone.trim()
                    && p.enabled == enabled
                    && DateTime::parse_from_rfc3339(&p.next_run_at).is_ok() =>
            {
                p.next_run_at.clone()
            }
            _ => next_dt.to_rfc3339(),
        };
        let rec = PersistentWorkflowSchedule {
            schedule_id: schedule_id.clone(),
            workspace_id,
            project_id,
            workflow_id,
            workflow_revision,
            cron_expr: cron.raw,
            timezone: timezone.trim().to_string(),
            misfire_policy,
            concurrency_policy,
            enabled,
            next_run_at,
            last_fired_slot: prev.as_ref().and_then(|p| p.last_fired_slot.clone()),
            active_run_ids: prev.as_ref().map(|p| p.active_run_ids.clone()).unwrap_or_default(),
            queued_slots: prev.as_ref().map(|p| p.queued_slots.clone()).unwrap_or_default(),
            skipped_misfire_count: prev.as_ref().map(|p| p.skipped_misfire_count).unwrap_or(0),
            updated_at: now_utc.to_rfc3339(),
        };
        self.state.schedules.insert(schedule_id, rec.clone());
        self.save()?;
        Ok(rec)
    }

    /// Pause (`enabled = false`) all enabled schedules belonging to `workspace_id` and persist atomically
    /// (`D19` / `REQ-03` rule 4 / `DEFECT-R2-04`: renewal restores capability without auto-restarting
    /// stopped channel schedules until the user manually re-enables them).
    pub fn disable_workspace_schedules(
        &mut self,
        workspace_id: &str,
        now_utc: DateTime<Utc>,
    ) -> Result<usize, String> {
        let mut paused = 0usize;
        let now_s = now_utc.to_rfc3339();
        for sched in self.state.schedules.values_mut() {
            if sched.workspace_id == workspace_id && sched.enabled {
                sched.enabled = false;
                sched.queued_slots.clear();
                sched.updated_at = now_s.clone();
                paused += 1;
            }
        }
        if paused > 0 {
            self.save()?;
        }
        Ok(paused)
    }

    /// Pause (`enabled = false`) a single schedule by ID and persist atomically.
    pub fn disable_schedule(
        &mut self,
        schedule_id: &str,
        now_utc: DateTime<Utc>,
    ) -> Result<bool, String> {
        let changed = if let Some(sched) = self.state.schedules.get_mut(schedule_id) {
            if sched.enabled {
                sched.enabled = false;
                sched.queued_slots.clear();
                sched.updated_at = now_utc.to_rfc3339();
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    /// Remove all schedules belonging to `(workspace_id, workflow_id)` and persist atomically.
    pub fn remove_workflow_schedules(
        &mut self,
        workspace_id: &str,
        workflow_id: &str,
    ) -> Result<usize, String> {
        let before = self.state.schedules.len();
        self.state
            .schedules
            .retain(|_, s| !(s.workspace_id == workspace_id && s.workflow_id == workflow_id));
        let removed = before.saturating_sub(self.state.schedules.len());
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Remove all schedules belonging to `workspace_id` and persist atomically (`R2-FIX-04`).
    pub fn remove_workspace_schedules(&mut self, workspace_id: &str) -> Result<usize, String> {
        let before = self.state.schedules.len();
        self.state
            .schedules
            .retain(|_, s| s.workspace_id != workspace_id);
        let removed = before.saturating_sub(self.state.schedules.len());
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Remove schedules belonging to `(workspace_id, workflow_id)` whose `schedule_id` is NOT in `keep_ids`.
    pub fn retain_workflow_schedules(
        &mut self,
        workspace_id: &str,
        workflow_id: &str,
        keep_ids: &[String],
    ) -> Result<usize, String> {
        let before = self.state.schedules.len();
        self.state.schedules.retain(|sid, s| {
            !(s.workspace_id == workspace_id && s.workflow_id == workflow_id)
                || keep_ids.iter().any(|k| k == sid)
        });
        let removed = before.saturating_sub(self.state.schedules.len());
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// Recover after Owner/machine restart (`REQ-44` #5): mark in-flight runs without exit receipt
    /// as `interrupted` (NEVER fake `succeeded`!) and evaluate missed slots per `MisfirePolicy`.
    pub fn recover_after_restart(
        &mut self,
        now_utc: DateTime<Utc>,
    ) -> Result<Vec<ScheduleDispatchDecision>, String> {
        for run in &mut self.state.runs {
            if run.status == "running" {
                run.status = "interrupted".to_string();
                run.finished_at = Some(now_utc.to_rfc3339());
                run.detail = Some("Owner 重启前未收到退出回执，已标记为中断（未伪造成功）".to_string());
            }
        }
        for sched in self.state.schedules.values_mut() {
            sched.active_run_ids.clear();
        }
        self.save()?;
        self.tick(now_utc)
    }

    /// Evaluate all enabled schedules at `now_utc`, enforcing misfire & concurrency policies.
    pub fn tick(
        &mut self,
        now_utc: DateTime<Utc>,
    ) -> Result<Vec<ScheduleDispatchDecision>, String> {
        let ids: Vec<String> = self.state.schedules.keys().cloned().collect();
        let mut decisions = Vec::new();

        for sid in ids {
            let Some(sched_snapshot) = self.state.schedules.get(&sid).cloned() else {
                continue;
            };
            if !sched_snapshot.enabled {
                continue;
            }
            let Ok(next_dt) = DateTime::parse_from_rfc3339(&sched_snapshot.next_run_at)
                .map(|d| d.with_timezone(&Utc))
            else {
                continue;
            };
            if now_utc < next_dt {
                continue;
            }

            let cron = CronSchedule::parse(&sched_snapshot.cron_expr)?;
            let tz = ScheduleTimezone::parse(&sched_snapshot.timezone)?;
            let future_next = next_fire_after_utc(&cron, &tz, now_utc)?;

            // Determine whether this trigger is on-time (within 59s grace window) vs missed during downtime
            let lag_secs = (now_utc - next_dt).num_seconds();
            let is_misfire = lag_secs >= 60;

            let slot_str = next_dt.to_rfc3339();
            if let Some(s) = self.state.schedules.get_mut(&sid) {
                s.next_run_at = future_next.to_rfc3339();
                s.updated_at = now_utc.to_rfc3339();
            }

            if is_misfire && sched_snapshot.misfire_policy == MisfirePolicy::Skip {
                if let Some(s) = self.state.schedules.get_mut(&sid) {
                    s.skipped_misfire_count = s.skipped_misfire_count.saturating_add(1);
                }
                continue;
            }

            // Dedup identical slot
            if sched_snapshot.last_fired_slot.as_deref() == Some(slot_str.as_str()) {
                continue;
            }

            let trigger_source = if is_misfire { "cron_catchup" } else { "cron" };
            let dec = self.apply_concurrency_and_record(&sid, trigger_source, Some(slot_str), now_utc)?;
            decisions.push(dec);
        }

        self.save()?;
        Ok(decisions)
    }

    /// Manually trigger a scheduled workflow (`REQ-44` #4): reuses exact concurrency & run record
    /// pipeline, and NEVER alters `schedule.next_run_at`!
    pub fn trigger_manual(
        &mut self,
        schedule_id: &str,
        now_utc: DateTime<Utc>,
    ) -> Result<ScheduleDispatchDecision, String> {
        if !self.state.schedules.contains_key(schedule_id) {
            return Err(format!("定时工作流 `{schedule_id}` 不存在"));
        }
        let dec = self.apply_concurrency_and_record(schedule_id, "manual", None, now_utc)?;
        self.save()?;
        Ok(dec)
    }

    /// Complete an active run (`succeeded` / `failed` / `cancelled`) and dequeue the next queued
    /// slot if `ConcurrencyPolicy::Queue` had pending items!
    pub fn complete_run(
        &mut self,
        schedule_id: &str,
        run_id: &str,
        final_status: &str,
        detail: Option<String>,
        now_utc: DateTime<Utc>,
    ) -> Result<Option<ScheduleDispatchDecision>, String> {
        if let Some(r) = self.state.runs.iter_mut().find(|r| r.run_id == run_id) {
            r.status = final_status.to_string();
            r.finished_at = Some(now_utc.to_rfc3339());
            r.detail = detail;
        }
        let next_queued = if let Some(s) = self.state.schedules.get_mut(schedule_id) {
            s.active_run_ids.retain(|id| id != run_id);
            if s.active_run_ids.is_empty() && !s.queued_slots.is_empty() {
                Some(s.queued_slots.remove(0))
            } else {
                None
            }
        } else {
            None
        };

        let dequeued_dec = if let Some(q) = next_queued {
            Some(self.apply_concurrency_and_record(
                schedule_id,
                &q.trigger_source,
                Some(q.slot_rfc3339),
                now_utc,
            )?)
        } else {
            None
        };
        self.save()?;
        Ok(dequeued_dec)
    }

    fn apply_concurrency_and_record(
        &mut self,
        schedule_id: &str,
        trigger_source: &str,
        slot: Option<String>,
        now_utc: DateTime<Utc>,
    ) -> Result<ScheduleDispatchDecision, String> {
        let sched = self
            .state
            .schedules
            .get_mut(schedule_id)
            .ok_or_else(|| format!("定时工作流 `{schedule_id}` 不存在"))?;

        if !sched.active_run_ids.is_empty() {
            match sched.concurrency_policy {
                ConcurrencyPolicy::Skip => {
                    return Ok(ScheduleDispatchDecision::SkippedConcurrent {
                        schedule_id: schedule_id.to_string(),
                    });
                }
                ConcurrencyPolicy::Reject => {
                    return Ok(ScheduleDispatchDecision::RejectedConcurrent {
                        schedule_id: schedule_id.to_string(),
                        reason: format!(
                            "定时工作流 `{schedule_id}` 已有运行中实例 ({})，并发策略 reject 已拒绝本次触发",
                            sched.active_run_ids.join(",")
                        ),
                    });
                }
                ConcurrencyPolicy::Queue => {
                    let slot_key = slot.clone().unwrap_or_else(|| format!("manual:{}", Uuid::new_v4().simple()));
                    if !sched.queued_slots.iter().any(|q| q.slot_rfc3339 == slot_key) {
                        sched.queued_slots.push(QueuedWorkflowSlot {
                            slot_rfc3339: slot_key.clone(),
                            trigger_source: trigger_source.to_string(),
                            enqueued_at: now_utc.to_rfc3339(),
                        });
                    }
                    return Ok(ScheduleDispatchDecision::Queued {
                        schedule_id: schedule_id.to_string(),
                        queue_depth: sched.queued_slots.len(),
                        scheduled_slot_rfc3339: slot,
                    });
                }
            }
        }

        let run_id = format!("srun_{}", &Uuid::new_v4().simple().to_string()[..12]);
        sched.active_run_ids.push(run_id.clone());
        if let Some(ref sl) = slot {
            sched.last_fired_slot = Some(sl.clone());
        }
        let wf_id = sched.workflow_id.clone();
        let wf_rev = sched.workflow_revision.clone();
        let proj_id = sched.project_id.clone();

        self.state.runs.push(ScheduledWorkflowRunRecord {
            run_id: run_id.clone(),
            schedule_id: schedule_id.to_string(),
            workflow_id: wf_id.clone(),
            workflow_revision: wf_rev.clone(),
            project_id: proj_id.clone(),
            trigger_source: trigger_source.to_string(),
            scheduled_slot_rfc3339: slot.clone(),
            status: "running".to_string(),
            started_at: now_utc.to_rfc3339(),
            finished_at: None,
            detail: None,
        });

        Ok(ScheduleDispatchDecision::ExecuteNow {
            schedule_id: schedule_id.to_string(),
            workflow_id: wf_id,
            workflow_revision: wf_rev,
            project_id: proj_id,
            run_id,
            trigger_source: trigger_source.to_string(),
            scheduled_slot_rfc3339: slot,
        })
    }

    pub fn store_path(&self) -> &Path {
        &self.store_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn t6_5_persistent_workflow_cron_timezone_dst_misfire_concurrency_manual_and_restart() {
        let dir = std::env::temp_dir().join(format!("wpmmcc-t65-cron-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("workflow-schedules.json");

        // 1. Invalid timezone & invalid cron MUST fail explicitly!
        assert!(ScheduleTimezone::parse("Mars/Olympus_Mons").is_err());
        assert!(CronSchedule::parse("99 * * * *").is_err());

        // 2. Timezone + DST transition test (America/New_York spring forward on 2026-03-08: 02:00 -> 03:00!)
        let ny = ScheduleTimezone::parse("America/New_York").unwrap();
        let cron_3am = CronSchedule::parse("0 3 * * *").unwrap();
        // 2026-03-08 06:30 UTC == 01:30 EST (UTC-5). Next 03:00 local is 2026-03-08 07:00 UTC (EDT, UTC-4)!
        let before_dst = Utc.with_ymd_and_hms(2026, 3, 8, 6, 30, 0).unwrap();
        let next_ny = next_fire_after_utc(&cron_3am, &ny, before_dst).unwrap();
        assert_eq!(next_ny, Utc.with_ymd_and_hms(2026, 3, 8, 7, 0, 0).unwrap());

        // Asia/Shanghai (+08:00): 09:00 local == 01:00 UTC
        let sh = ScheduleTimezone::parse("Asia/Shanghai").unwrap();
        let cron_9am = CronSchedule::parse("0 9 * * *").unwrap();
        let t0 = Utc.with_ymd_and_hms(2026, 5, 1, 0, 0, 0).unwrap();
        assert_eq!(
            next_fire_after_utc(&cron_9am, &sh, t0).unwrap(),
            Utc.with_ymd_and_hms(2026, 5, 1, 1, 0, 0).unwrap()
        );

        let mut sched = PersistentWorkflowScheduler::load(store_path.clone()).unwrap();

        // 3. Upsert schedules covering ALL concurrency policies (Queue, Skip, Reject) & misfire policies!
        let base_t = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
        let s_queue = sched
            .upsert_schedule(
                "sch_queue".into(),
                "ws_personal".into(),
                "proj_1".into(),
                "wf_1".into(),
                "rev_2".into(),
                "*/5 * * * *",
                "UTC",
                MisfirePolicy::CatchupOnce,
                ConcurrencyPolicy::Queue,
                true,
                base_t,
            )
            .unwrap();
        assert_eq!(s_queue.next_run_at, "2026-06-01T10:05:00+00:00");

        let _ = sched
            .upsert_schedule(
                "sch_skip".into(),
                "ws_personal".into(),
                "proj_1".into(),
                "wf_2".into(),
                "rev_1".into(),
                "*/5 * * * *",
                "UTC",
                MisfirePolicy::Skip,
                ConcurrencyPolicy::Skip,
                true,
                base_t,
            )
            .unwrap();

        let _ = sched
            .upsert_schedule(
                "sch_reject".into(),
                "ws_personal".into(),
                "proj_1".into(),
                "wf_3".into(),
                "rev_1".into(),
                "*/5 * * * *",
                "UTC",
                MisfirePolicy::CatchupOnce,
                ConcurrencyPolicy::Reject,
                true,
                base_t,
            )
            .unwrap();

        // 4. Manual run executes immediately WITHOUT shifting `next_run_at`!
        let orig_next = sched.get_schedule("sch_queue").unwrap().next_run_at.clone();
        let manual_t = Utc.with_ymd_and_hms(2026, 6, 1, 10, 2, 0).unwrap();
        let dec_m = sched.trigger_manual("sch_queue", manual_t).unwrap();
        let manual_run_id = match dec_m {
            ScheduleDispatchDecision::ExecuteNow { run_id, trigger_source, .. } => {
                assert_eq!(trigger_source, "manual");
                run_id
            }
            other => panic!("expected ExecuteNow for manual run, got {other:?}"),
        };
        assert_eq!(
            sched.get_schedule("sch_queue").unwrap().next_run_at,
            orig_next,
            "manual run MUST NOT shift next_run_at!"
        );

        // 5. While `sch_queue` is still running, scheduled tick at 10:05 queues it (`ConcurrencyPolicy::Queue`)!
        let tick_1005 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 5, 0).unwrap();
        let decs_1005 = sched.tick(tick_1005).unwrap();
        assert!(decs_1005.iter().any(|d| matches!(
            d,
            ScheduleDispatchDecision::Queued { schedule_id, queue_depth: 1, .. } if schedule_id == "sch_queue"
        )));
        // Completing manual run automatically dequeues & executes the queued 10:05 slot!
        let dequeued = sched
            .complete_run("sch_queue", &manual_run_id, "succeeded", None, tick_1005)
            .unwrap();
        assert!(matches!(
            dequeued,
            Some(ScheduleDispatchDecision::ExecuteNow { schedule_id, .. }) if schedule_id == "sch_queue"
        ));

        // 6. ConcurrencyPolicy::Skip and ConcurrencyPolicy::Reject while active!
        assert!(matches!(
            sched.trigger_manual("sch_skip", tick_1005).unwrap(),
            ScheduleDispatchDecision::SkippedConcurrent { .. }
        ));
        assert!(matches!(
            sched.trigger_manual("sch_reject", tick_1005).unwrap(),
            ScheduleDispatchDecision::RejectedConcurrent { .. }
        ));

        // 7. Simulate Owner crash & restart 20 minutes later (10:25):
        //    - Previous `running` runs become `interrupted` (NEVER fake `succeeded`!)
        //    - `sch_queue` (CatchupOnce) fires ONCE (`cron_catchup`)
        //    - `sch_skip` (MisfirePolicy::Skip) SKIPS downtime missed slots & advances `next_run_at` to 10:30!
        drop(sched);
        let mut reloaded = PersistentWorkflowScheduler::load(store_path.clone()).unwrap();
        let restart_t = Utc.with_ymd_and_hms(2026, 6, 1, 10, 25, 0).unwrap();
        let rec_decs = reloaded.recover_after_restart(restart_t).unwrap();

        let interrupted_runs = reloaded
            .list_runs(None)
            .into_iter()
            .filter(|r| r.status == "interrupted")
            .count();
        assert!(interrupted_runs >= 1, "in-flight runs before crash must be marked interrupted");

        assert!(
            rec_decs.iter().any(|d| matches!(
                d,
                ScheduleDispatchDecision::ExecuteNow { schedule_id, trigger_source, .. }
                    if schedule_id == "sch_queue" && trigger_source == "cron_catchup"
            )),
            "CatchupOnce must fire exactly once after downtime: {rec_decs:?}"
        );
        assert!(
            !rec_decs.iter().any(|d| matches!(
                d,
                ScheduleDispatchDecision::ExecuteNow { schedule_id, .. } if schedule_id == "sch_skip"
            )),
            "MisfirePolicy::Skip must NOT catch up missed downtime slots"
        );
        assert_eq!(reloaded.get_schedule("sch_skip").unwrap().skipped_misfire_count, 1);
        assert_eq!(
            reloaded.get_schedule("sch_skip").unwrap().next_run_at,
            "2026-06-01T10:30:00+00:00"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

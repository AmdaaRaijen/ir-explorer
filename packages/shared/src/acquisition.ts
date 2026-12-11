/**
 * What to acquire from a compromised server. One source of truth: the checklist on the incident page and the acquisition
 * script (scripts/acquire/ir-acquire.sh) both follow it; a test asserts the script collects exactly these kinds.
 * `kind` is the last part of the artifact folder name: <HOST>_<YYYYMMDDTHHMMSSZ>_<kind>.
 */
export interface AcqItem {
  kind: string;
  label: string;
  level: "required" | "recommended" | "optional";
  /** server paths (or patterns) the script collects; each one appears literally in the script */
  paths: string[];
  /** which app feature or IR question it serves */
  why: string;
}

export const ACQ_ITEMS: AcqItem[] = [
  {
    kind: "var_log", label: "System and web server logs", level: "required", paths: ["/var/log"],
    why: "Access, error, secure and messages logs: everything in Discover comes from here.",
  },
  {
    kind: "etc_httpd", label: "Apache configuration", level: "required", paths: ["/etc/httpd"],
    why: "The active config links each log to its virtual host and DocumentRoot, which is how requests resolve to source files.",
  },
  {
    kind: "var_www", label: "Web application source", level: "required", paths: ["/var/www"],
    why: "Source code plus a complete listing: the Source page, and the log-to-code resolver (exact file, route, method line).",
  },
  {
    kind: "volatile", label: "Volatile state", level: "recommended", paths: ["ps", "ss", "netstat", "lsof", "who", "last", "date", "uname", "ip", "/var/spool/cron", "/proc"],
    why: "Running processes, connections, open files, logged-in users and the clock, and where each listening process runs from (listen_procs.txt). Collect this first: it is lost on reboot.",
  },
  {
    kind: "app", label: "Application outside /var/www", level: "optional", paths: ["APP_DIR"],
    why: "An app found during triage that lives elsewhere, e.g. Node behind a reverse proxy in /home/<user>/app with its pm2 logs, or /opt/<app>: pass each dir as an argument after the output dir.",
  },
  {
    kind: "tmp", label: "Temporary directories", level: "recommended", paths: ["/tmp", "/var/tmp", "/dev/shm"],
    why: "Where webshells and attacker tools are usually staged.",
  },
  {
    kind: "system", label: "Accounts, persistence and shell history", level: "recommended",
    paths: [
      "/etc/passwd", "/etc/group", "/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly",
      "/var/spool/cron", "/etc/systemd/system", "/usr/lib/systemd/system", "/etc/ssh/sshd_config",
      "/root/.bash_history", "/root/.ssh/authorized_keys", "/home/*/.bash_history", "/home/*/.ssh/authorized_keys",
    ],
    why: "Which accounts exist, what runs on a schedule or at boot, who can log in over SSH, and what was typed.",
  },
  {
    kind: "etc_php", label: "PHP configuration", level: "recommended", paths: ["/etc/php.ini", "/etc/php.d", "/etc/php-fpm.d", "/etc/php"],
    why: "Disabled functions, upload limits and auto_prepend_file tricks that explain how code ran.",
  },
  {
    kind: "etc_mysql", label: "Database configuration", level: "optional", paths: ["/etc/my.cnf", "/etc/my.cnf.d", "/etc/mysql"],
    why: "Which database the application talked to, and how it was exposed.",
  },
];

/** also collected by the script when present: the Debian/Ubuntu Apache config (/etc/apache2) and nginx (/etc/nginx), read by the vhost parser */
export const ACQ_EXTRA_KINDS = ["etc_apache2", "etc_nginx"];

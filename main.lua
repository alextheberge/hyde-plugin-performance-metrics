-- Performance Metrics Plugin for Hyde
-- Provides static analysis of generated HTML to detect performance risks

hyde.log("info", "Performance Metrics plugin loaded")

local function result_ok(command, data, warnings)
  data = data or {}
  if command then data.command = command end
  local payload = { data = data }
  if warnings and #warnings > 0 then payload.warnings = warnings end
  return true, payload
end

local function result_err(command, message)
  local payload = { errors = { message } }
  if command then
    payload.data = { command = command }
  end
  return false, payload
end

local function trim(str)
  return (str or ""):gsub("^%s+", ""):gsub("%s+$", "")
end

local function read_file(path)
  -- Validate FS API availability
  if not hyde.fs or type(hyde.fs.read) ~= "function" then
    hyde.log("error", "[performance-metrics] File system read API unavailable")
    return nil
  end
  
  local ok, content = pcall(hyde.fs.read, path)
  if not ok then return nil end
  return content
end

local function file_size(path)
  if hyde.fs.stat then
    local ok, stat = pcall(hyde.fs.stat, path)
    if ok and stat and stat.size then
      return stat.size
    end
  end
  local content = read_file(path)
  if not content then return nil end
  return #content
end

local function resolve_path(base_dir, current_file, asset_path)
  if asset_path:match("^https?://") or asset_path:match("^//") then
    return nil -- external asset
  end
  if asset_path:match("^/") then
    return base_dir .. asset_path
  end
  local dir = current_file:match("(.*/)")
  if not dir then return base_dir .. "/" .. asset_path end
  if asset_path:match("^%.%./") then
    local path = dir .. asset_path
    return path:gsub("%./", "")
  end
  return dir .. asset_path
end

local function find_html_files(target)
  local pattern = target
  if hyde.fs.is_directory and hyde.fs.is_directory(target) or target:sub(-1) == "/" then
    pattern = target:gsub("/+$", "") .. "/**/*.html"
  elseif target:sub(-5) ~= ".html" then
    pattern = target .. "/**/*.html"
  end
  local files = hyde.fs.glob(pattern)
  local results = {}
  for _, file in ipairs(files) do
    if hyde.fs.exists(file) then
      table.insert(results, file)
    end
  end
  return results
end

local function parse_assets(content, file, base_dir)
  local css_files = {}
  for markup in content:gmatch("<link[^>]+rel%s*=%s*\"stylesheet\"[^>]*>") do
    local href = trim(markup:match("href%s*=%s*\"(.-)\"") or markup:match("href%s*=%s*'(.-)'") or "")
    if href ~= "" then
      table.insert(css_files, href)
    end
  end

  local js_files = {}
  for markup in content:gmatch("<script[^>]*src[^>]*>") do
    local src = trim(markup:match("src%s*=%s*\"(.-)\"") or markup:match("src%s*=%s*'(.-)'") or "")
    if src ~= "" then
      table.insert(js_files, src)
    end
  end

  local inline_total = 0
  for markup in content:gmatch("<script[^>]*>(.-)</script>") do
    local has_src = markup:match("^%s*<") -- indicates nested tags; exclude if there is src
    if not has_src then
      inline_total = inline_total + #markup
    end
  end

  local images = {}
  for markup in content:gmatch("<img[^>]*>") do
    local src = trim(markup:match("src%s*=%s*\"(.-)\"") or markup:match("src%s*=%s*'(.-)'") or "")
    if src ~= "" then
      table.insert(images, src)
    end
  end

  local function size_for_assets(list)
    local total = 0
    local largest = 0
    local largest_file = nil
    for _, asset in ipairs(list) do
      local path = resolve_path(base_dir, file, asset)
      if path and hyde.fs.exists(path) then
        local size = file_size(path) or 0
        total = total + size
        if size > largest then
          largest = size
          largest_file = path
        end
      end
    end
    return total, largest, largest_file
  end

  local css_total, css_largest, css_largest_file = size_for_assets(css_files)
  local js_total, js_largest, js_largest_file = size_for_assets(js_files)

  local max_image = 0
  local max_image_file = nil
  for _, asset in ipairs(images) do
    local path = resolve_path(base_dir, file, asset)
    if path and hyde.fs.exists(path) then
      local size = file_size(path) or 0
      if size > max_image then
        max_image = size
        max_image_file = path
      end
    end
  end

  return {
    css = {files = css_files, total = css_total, max = css_largest, max_file = css_largest_file},
    js = {files = js_files, total = js_total, max = js_largest, max_file = js_largest_file},
    inline_js = inline_total,
    images = {files = images, count = #images, max = max_image, max_file = max_image_file}
  }
end

local function format_bytes(bytes)
  if bytes == nil then return "0 KB" end
  return string.format("%.1f KB", bytes / 1024)
end

local function analyze_file(file, thresholds, base_dir)
  local content = read_file(file)
  if not content then return nil end

  local html_size = #content
  local assets = parse_assets(content, file, base_dir)

  local findings = {}
  if html_size > thresholds.max_html then
    table.insert(findings, string.format("HTML size %s exceeds %s", format_bytes(html_size), format_bytes(thresholds.max_html)))
  end
  if assets.css.max and assets.css.max > thresholds.max_asset then
    table.insert(findings, string.format("CSS file %s is large (%s)", assets.css.max_file or "unknown", format_bytes(assets.css.max)))
  end
  if assets.js.max and assets.js.max > thresholds.max_asset then
    table.insert(findings, string.format("JS file %s is large (%s)", assets.js.max_file or "unknown", format_bytes(assets.js.max)))
  end
  if assets.inline_js > thresholds.max_inline then
    table.insert(findings, string.format("Inline scripts total %s which may block rendering", format_bytes(assets.inline_js)))
  end
  if assets.images.max and assets.images.max > thresholds.max_image then
    table.insert(findings, string.format("Image %s is large (%s)", assets.images.max_file or "unknown", format_bytes(assets.images.max)))
  end

  return {
    file = file,
    html_size = html_size,
    css_total = assets.css.total,
    css_max = assets.css.max,
    css_files = #assets.css.files,
    js_total = assets.js.total,
    js_max = assets.js.max,
    js_files = #assets.js.files,
    inline_js = assets.inline_js,
    image_count = assets.images.count,
    image_max = assets.images.max,
    warnings = findings
  }
end

local function summarize(metrics)
  local totals = {
    pages = #metrics,
    html = 0,
    css = 0,
    js = 0,
    images = 0,
    warnings = 0
  }
  for _, page in ipairs(metrics) do
    totals.html = totals.html + page.html_size
    totals.css = totals.css + page.css_total
    totals.js = totals.js + page.js_total
    totals.images = totals.images + page.image_count
    totals.warnings = totals.warnings + #page.warnings
  end
  return totals
end

-- Accepted arguments:
--   `dir` (string, optional): The directory of generated HTML files to scan. Defaults to "_site".
--   `report` (string, optional): If provided, a JSON report will be written to this file path.
--   `max-html` (number, optional): Threshold for HTML file size in KB. Defaults to 200.
--   `max-asset` (number, optional): Threshold for single CSS/JS file size in KB. Defaults to 150.
--   `max-inline` (number, optional): Threshold for inline script total size in KB. Defaults to 50.
--   `max-image` (number, optional): Threshold for single image file size in KB. Defaults to 500.
hyde.commands.register("performance-metrics:scan", {
  description = "Scan HTML for performance tuning insights",
  run = function(args)
    -- Validate args is a table
    if type(args) ~= "table" then
      hyde.log("error", "[performance-metrics] Invalid arguments: expected table")
      return result_err("performance-metrics:scan", "Invalid arguments: expected table with optional 'dir', 'report', and threshold fields")
    end

    -- Validate dir parameter
    local target_dir = args.dir or "_site"
    if type(target_dir) ~= "string" or #target_dir == 0 then
      hyde.log("error", "[performance-metrics] Invalid 'dir' parameter")
      return result_err("performance-metrics:scan", "Invalid 'dir' parameter: expected non-empty string (e.g., '_site')")
    end

    -- Validate report parameter if provided
    local report_path = args.report
    if report_path ~= nil then
      if type(report_path) ~= "string" or #report_path == 0 then
        hyde.log("error", "[performance-metrics] Invalid 'report' parameter")
        return result_err("performance-metrics:scan", "Invalid 'report' parameter: expected non-empty string path (e.g., 'performance-report.json')")
      end
    end

    -- Validate and clamp threshold parameters
    local max_html_val = tonumber(args["max-html"])
    if args["max-html"] ~= nil and not max_html_val then
      hyde.log("warning", "[performance-metrics] Invalid 'max-html' parameter, using default 200 KB")
      max_html_val = 200
    end
    
    local max_asset_val = tonumber(args["max-asset"])
    if args["max-asset"] ~= nil and not max_asset_val then
      hyde.log("warning", "[performance-metrics] Invalid 'max-asset' parameter, using default 150 KB")
      max_asset_val = 150
    end
    
    local max_inline_val = tonumber(args["max-inline"])
    if args["max-inline"] ~= nil and not max_inline_val then
      hyde.log("warning", "[performance-metrics] Invalid 'max-inline' parameter, using default 50 KB")
      max_inline_val = 50
    end
    
    local max_image_val = tonumber(args["max-image"])
    if args["max-image"] ~= nil and not max_image_val then
      hyde.log("warning", "[performance-metrics] Invalid 'max-image' parameter, using default 500 KB")
      max_image_val = 500
    end

    local thresholds = {
      max_html = (max_html_val or 200) * 1024,
      max_asset = (max_asset_val or 150) * 1024,
      max_inline = (max_inline_val or 50) * 1024,
      max_image = (max_image_val or 500) * 1024
    }

    if not hyde.fs or not hyde.fs.exists then
      hyde.log("error", "[performance-metrics] File system API unavailable")
      return result_err("performance-metrics:scan", "File system API unavailable")
    end

    if not hyde.fs.exists(target_dir) then
      local msg = string.format("Target path '%s' does not exist", target_dir)
      hyde.log("error", "[performance-metrics] " .. msg)
      if hyde.ui and hyde.ui.console and hyde.ui.console.log then
        hyde.ui.console.log("⚠️ " .. msg)
      end
      return result_err("performance-metrics:scan", msg)
    end

    local files = find_html_files(target_dir)
    if #files == 0 then
      local msg = string.format("No HTML files found under %s", target_dir)
      hyde.log("warning", "[performance-metrics] " .. msg)
      if hyde.ui and hyde.ui.console and hyde.ui.console.log then
        hyde.ui.console.log("ℹ️ " .. msg)
      end
      return result_ok("performance-metrics:scan", { pages_scanned = 0, warnings = 0 })
    end

    hyde.log("info", string.format("[performance-metrics] Analyzing %d HTML files", #files))
    if hyde.ui and hyde.ui.console and hyde.ui.console.log then
      hyde.ui.console.log(string.format("🚀 Analyzing %d HTML files for performance...\n", #files))
    end

    local metrics = {}
    for _, file in ipairs(files) do
      local data = analyze_file(file, thresholds, target_dir)
      if data then
        table.insert(metrics, data)
        if #data.warnings > 0 and hyde.ui and hyde.ui.console and hyde.ui.console.log then
          hyde.ui.console.log(string.format("❗ %s", file))
          for _, warning in ipairs(data.warnings) do
            hyde.ui.console.log("   • " .. warning)
          end
          hyde.ui.console.log("")
        end
      end
    end

    local totals = summarize(metrics)
    hyde.log("info", string.format("[performance-metrics] Scanned %d pages, found %d warnings", totals.pages, totals.warnings))
    
    if hyde.ui and hyde.ui.console and hyde.ui.console.log then
      hyde.ui.console.log("📊 Summary")
      hyde.ui.console.log(string.format("   Pages scanned: %d", totals.pages))
      hyde.ui.console.log(string.format("   Total HTML size: %s", format_bytes(totals.html)))
      hyde.ui.console.log(string.format("   Total CSS size: %s", format_bytes(totals.css)))
      hyde.ui.console.log(string.format("   Total JS size: %s", format_bytes(totals.js)))
      hyde.ui.console.log(string.format("   Total images: %d", totals.images))
      if totals.warnings == 0 then
        hyde.ui.console.log("\n✅ No performance warnings detected.")
      else
        hyde.ui.console.log(string.format("\n⚠️ %d warnings detected. Review the details above.", totals.warnings))
      end
    end

    if report_path then
      local payload = {
        generated_at = os.date("!%Y-%m-%dT%H:%M:%SZ"),
        target = target_dir,
        thresholds = thresholds,
        totals = totals,
        pages = metrics
      }
      local ok, encoded = pcall(hyde.json.encode, payload)
      if ok then
        local write_ok, write_err = pcall(hyde.fs.write, report_path, encoded)
        if write_ok then
          hyde.log("info", "[performance-metrics] Report written to " .. report_path)
          if hyde.ui and hyde.ui.console and hyde.ui.console.log then
            hyde.ui.console.log(string.format("📝 Report written to %s", report_path))
          end
        else
          hyde.log("error", "[performance-metrics] Failed to write report: " .. (write_err or "unknown error"))
          if hyde.ui and hyde.ui.console and hyde.ui.console.log then
            hyde.ui.console.log("⚠️ Failed to write report file")
          end
        end
      else
        hyde.log("error", "[performance-metrics] Failed to encode JSON report")
        if hyde.ui and hyde.ui.console and hyde.ui.console.log then
          hyde.ui.console.log("⚠️ Failed to encode JSON report; skipping write.")
        end
      end
    end

    return result_ok("performance-metrics:scan", {
      pages_scanned = totals.pages,
      total_warnings = totals.warnings,
      totals = totals
    })
  end
})

hyde.log("info", "Performance Metrics commands registered")

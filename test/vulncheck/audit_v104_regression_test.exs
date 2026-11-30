defmodule VulnCheck.AuditV104RegressionTest do
  use ExUnit.Case, async: false

  alias VulnCheck.{Cache, Config, Entrypoints, Explain, Solver}
  alias VulnCheck.Beam.{CallGraph, Loader}
  alias VulnCheck.Cache.BeamCodec
  alias VulnCheck.Feeds.HexRetired
  alias VulnCheck.Report.{CycloneDX, GitHub, GitLab, Markdown, OpenVEX, SARIF, Terminal}
  alias VulnCheck.Report.JSON, as: JSONReport
  alias VulnCheck.Test.{Beams, HTTPServer, Tmp}
  alias VulnCheck.Types.{Advisory, CallEdge, MFA, Package, ScanReport, Summary, Workspace}

  defp mfa(mod, fun, arity), do: %MFA{module: mod, function: fun, arity: arity}

  defp advisory(id, pkg, opts) do
    %Advisory{
      id: id,
      aliases: Keyword.get(opts, :aliases, []),
      package: pkg,
      summary: Keyword.get(opts, :summary, id),
      severity: Keyword.get(opts, :severity, :high),
      affected_routines: Keyword.get(opts, :affected_routines, []),
      affected_modules: Keyword.get(opts, :affected_modules, [])
    }
  end

  defp scan_workspace(ws, advisories) do
    cfg = %Config{project_dir: ws.root_dir}
    %{modules: modules} = Loader.load_workspace(ws, cfg, cache: false)
    graph = CallGraph.build(modules)
    {model, graph} = Entrypoints.build(ws, graph, cfg)
    index = Solver.index(ws, graph, model, cfg)
    findings = Solver.solve(ws, graph, model, advisories, cfg)
    warnings = Solver.dynamic_dispatch_warnings(findings)
    {findings, graph, index, modules, warnings}
  end

  # -- Fix 1: Module atoms used as data must not create :supervisor_child edges --

  describe "Fix 1: data module references do not fabricate proven :supervisor_child edges" do
    test "PromEx plugins/0 router config does not steal trace from Endpoint -> Router -> Flop" do
      root = Tmp.mkdir!("v104-promex")
      ebin = &Path.join(root, "_build/prod/lib/#{&1}/ebin")

      Beams.compile!(ebin.("flop"), [
        {"flop.ex",
         """
         defmodule FlopV104 do
           def validate_and_run(params, _opts), do: {:ok, params}
         end
         """}
      ])

      Beams.compile!(ebin.("bandit"), [
        {"bandit.ex",
         """
         defmodule Bandit do
           def child_spec(opts), do: %{id: Bandit, start: {Bandit, :start_link, [opts]}}
           def start_link(opts), do: {:ok, opts}
         end
         """}
      ])

      Beams.compile!(ebin.("prom_ex"), [
        {"prom_ex.ex",
         """
         defmodule PromExV104.Plugins.Phoenix do
           def event_metrics(opts), do: opts
         end
         """}
      ])

      Beams.compile!(ebin.("phoenix"), [
        {"phoenix.ex",
         """
         defmodule Phoenix.Router do
           def __call__(conn, {_meta, _prepare, _pipe, {plug, opts}}) do
             plug.call(conn, plug.init(opts))
           end
         end

         defmodule Phoenix.LiveView do
           @callback mount(term(), term(), term()) :: term()
         end

         defmodule Phoenix.LiveView.Plug do
           def init(opts), do: opts
           def call(conn, _opts), do: conn
         end
         """}
      ])

      Beams.compile!(ebin.("my_app"), [
        {"my_app.ex",
         """
         defmodule MyAppV104.PromEx do
           @behaviour Supervisor

           def start_link(opts), do: Supervisor.start_link(__MODULE__, opts, name: __MODULE__)

           @impl true
           def init(_opts) do
             _plugins = plugins()
             Supervisor.init([], strategy: :one_for_one)
           end

           def plugins do
             [{PromExV104.Plugins.Phoenix, router: MyAppV104Web.Router}]
           end
         end

         defmodule MyAppV104Web.ItemsLive do
           @behaviour Phoenix.LiveView

           @impl true
           def mount(params, _session, _socket), do: FlopV104.validate_and_run(params, [])
         end

         defmodule MyAppV104Web.Router do
           def init(opts), do: opts

           def call(conn, opts) do
             Phoenix.Router.__call__(conn, __match_route__(["items"], "GET", opts, nil))
           end

           def __match_route__(["items"], "GET", _host, _opts) do
             {
               %{
                 plug: Phoenix.LiveView.Plug,
                 phoenix_live_view: {MyAppV104Web.ItemsLive, :index, [], %{}}
               },
               & &1,
               & &1,
               {Phoenix.LiveView.Plug, :index}
             }
           end
         end

         defmodule MyAppV104Web.Endpoint do
           def init(opts), do: opts
           def call(conn, opts), do: MyAppV104Web.Router.call(conn, opts)
         end

         defmodule MyAppV104.Application do
           @behaviour Application

           @impl true
           def start(_type, _args) do
             children = [
               MyAppV104.PromEx,
               {Bandit, plug: MyAppV104Web.Endpoint}
             ]

             Supervisor.start_link(children, strategy: :one_for_one)
           end

           @impl true
           def stop(_state), do: :ok
         end
         """}
      ])

      Beams.write_app!(ebin.("flop"), "flop")
      Beams.write_app!(ebin.("bandit"), "bandit")
      Beams.write_app!(ebin.("prom_ex"), "prom_ex")
      Beams.write_app!(ebin.("phoenix"), "phoenix")

      Beams.write_app!(ebin.("my_app"), "my_app",
        applications: [:kernel, :stdlib, :elixir, :flop, :bandit, :prom_ex, :phoenix],
        mod: "Elixir.MyAppV104.Application"
      )

      ws = %Workspace{
        root_dir: root,
        project_type: :mix,
        project_name: "my_app",
        env: :prod,
        otp_release: "27.0",
        root_apps: ["my_app"],
        root_ebin_dirs: [ebin.("my_app")],
        packages: %{
          "flop" => %Package{
            name: "flop",
            version: "0.26.0",
            source: :hex,
            scope: :prod,
            otp_app: "flop",
            ebin_dir: ebin.("flop")
          },
          "bandit" => %Package{
            name: "bandit",
            version: "1.5.0",
            source: :hex,
            scope: :prod,
            otp_app: "bandit",
            ebin_dir: ebin.("bandit")
          },
          "prom_ex" => %Package{
            name: "prom_ex",
            version: "1.11.0",
            source: :hex,
            scope: :prod,
            otp_app: "prom_ex",
            ebin_dir: ebin.("prom_ex")
          },
          "phoenix" => %Package{
            name: "phoenix",
            version: "1.7.0",
            source: :hex,
            scope: :prod,
            otp_app: "phoenix",
            ebin_dir: ebin.("phoenix")
          }
        }
      }

      target = mfa("Elixir.FlopV104", "validate_and_run", 2)
      adv = advisory("ADV-FLOP-1", "flop", affected_routines: [target])

      {[finding], graph, _index, modules, _warnings} = scan_workspace(ws, [adv])

      assert finding.verdict == :reachable
      assert finding.reason == :call_chain_proven

      trace_mods = Enum.map(finding.trace, &(&1.mfa && &1.mfa.module))
      assert "Elixir.MyAppV104Web.Endpoint" in trace_mods
      assert "Elixir.MyAppV104Web.Router" in trace_mods
      assert "Elixir.MyAppV104Web.ItemsLive" in trace_mods
      refute "Elixir.MyAppV104.PromEx" in trace_mods

      # Verify PromEx.plugins/0 emits no :supervisor_child edge to Router
      promex_edges = Map.get(graph.out_edges, mfa("Elixir.MyAppV104.PromEx", "plugins", 0), [])
      refute Enum.any?(promex_edges, &(&1.to.module == "Elixir.MyAppV104Web.Router"))

      # Router still appears in module_refs (soundness escape metadata preserved)
      promex_summary = modules["Elixir.MyAppV104.PromEx"]

      assert Enum.any?(
               promex_summary.module_refs,
               fn {_from, target, _, _} -> target == "Elixir.MyAppV104Web.Router" end
             )

      refute Enum.any?(
               promex_summary.activation_refs,
               fn {_from, target, _, _} -> target == "Elixir.MyAppV104Web.Router" end
             )
    end

    test "unmounted router referenced only in PromEx config is not marked reachable" do
      root = Tmp.mkdir!("v104-promex-unmounted")
      ebin = &Path.join(root, "_build/prod/lib/#{&1}/ebin")

      Beams.compile!(ebin.("flop"), [
        {"flop.ex",
         """
         defmodule FlopUnmountedV104 do
           def validate_and_run(params, _opts), do: {:ok, params}
         end
         """}
      ])

      Beams.compile!(ebin.("my_app"), [
        {"my_app.ex",
         """
         defmodule UnmountedV104.Router do
           def init(opts), do: opts
           def call(conn, _opts), do: FlopUnmountedV104.validate_and_run(conn, [])
         end

         defmodule UnmountedV104.PromEx do
           @behaviour Supervisor
           def start_link(opts), do: Supervisor.start_link(__MODULE__, opts)

           @impl true
           def init(_opts) do
             _ = plugins()
             Supervisor.init([], strategy: :one_for_one)
           end

           def plugins, do: [{:phoenix_plugin, router: UnmountedV104.Router}]
         end

         defmodule UnmountedV104.Application do
           @behaviour Application
           @impl true
           def start(_type, _args) do
             Supervisor.start_link([UnmountedV104.PromEx], strategy: :one_for_one)
           end

           @impl true
           def stop(_state), do: :ok
         end
         """}
      ])

      Beams.write_app!(ebin.("flop"), "flop")

      Beams.write_app!(ebin.("my_app"), "my_app",
        applications: [:kernel, :stdlib, :elixir, :flop],
        mod: "Elixir.UnmountedV104.Application"
      )

      ws = %Workspace{
        root_dir: root,
        project_type: :mix,
        project_name: "my_app",
        env: :prod,
        otp_release: "27.0",
        root_apps: ["my_app"],
        root_ebin_dirs: [ebin.("my_app")],
        packages: %{
          "flop" => %Package{
            name: "flop",
            version: "0.26.0",
            source: :hex,
            scope: :prod,
            otp_app: "flop",
            ebin_dir: ebin.("flop")
          }
        }
      }

      target = mfa("Elixir.FlopUnmountedV104", "validate_and_run", 2)
      adv = advisory("ADV-FLOP-UNMOUNTED", "flop", affected_routines: [target])

      {[finding], _ep, _index, _modules, _warnings} = scan_workspace(ws, [adv])
      assert finding.verdict == :unreachable
      assert finding.reason == :function_not_called
    end

    test "Finch valid_opts_to_map/1 storing Pool module in a map does not fabricate pool callback edges" do
      root = Tmp.mkdir!("v104-finch-map")
      ebin = &Path.join(root, "_build/prod/lib/#{&1}/ebin")

      Beams.compile!(ebin.("finch"), [
        {"finch.ex",
         """
         defmodule FinchV104.HTTP2.Pool do
           @behaviour GenServer

           @impl true
           def init(opts), do: {:ok, opts}

           def connected(state, _conn, _ref), do: FinchV104.Danger.boom(state)
         end

         defmodule FinchV104.Danger do
           def boom(x), do: x
         end

         defmodule FinchV104 do
           def valid_opts_to_map(opts) do
             mod = FinchV104.HTTP2.Pool
             %{mod: mod, count: length(opts)}
           end
         end
         """}
      ])

      Beams.compile!(ebin.("app"), [
        {"app.ex",
         """
         defmodule FinchAppV104.Application do
           @behaviour Application

           @impl true
           def start(_type, _args) do
             _map = FinchV104.valid_opts_to_map([])
             {:ok, self()}
           end

           @impl true
           def stop(_state), do: :ok
         end
         """}
      ])

      Beams.write_app!(ebin.("finch"), "finch")

      Beams.write_app!(ebin.("app"), "app",
        applications: [:kernel, :stdlib, :elixir, :finch],
        mod: "Elixir.FinchAppV104.Application"
      )

      ws = %Workspace{
        root_dir: root,
        project_type: :mix,
        project_name: "app",
        env: :prod,
        otp_release: "27.0",
        root_apps: ["app"],
        root_ebin_dirs: [ebin.("app")],
        packages: %{
          "finch" => %Package{
            name: "finch",
            version: "0.19.0",
            source: :hex,
            scope: :prod,
            otp_app: "finch",
            ebin_dir: ebin.("finch")
          }
        }
      }

      target = mfa("Elixir.FinchV104.Danger", "boom", 1)
      adv = advisory("ADV-FINCH-POOL", "finch", affected_routines: [target])

      {[finding], graph, _index, modules, _warnings} = scan_workspace(ws, [adv])

      assert finding.verdict == :unreachable
      assert finding.reason == :function_not_called

      opts_edges = Map.get(graph.out_edges, mfa("Elixir.FinchV104", "valid_opts_to_map", 1), [])
      refute Enum.any?(opts_edges, &(&1.to.module == "Elixir.FinchV104.HTTP2.Pool"))

      finch_summary = modules["Elixir.FinchV104"]

      assert Enum.any?(
               finch_summary.module_refs,
               fn {_from, target, _, _} -> target == "Elixir.FinchV104.HTTP2.Pool" end
             )

      refute Enum.any?(
               finch_summary.activation_refs,
               fn {_from, target, _, _} -> target == "Elixir.FinchV104.HTTP2.Pool" end
             )
    end
  end

  # -- Fix 2 & 3: Protocol dispatch fan-out & [POTENTIALLY REACHABLE] tiering --

  describe "Fix 2 & Fix 3: unresolved protocol fan-out precision and verdict tiering" do
    defp build_protocol_fixture!(name, app_extra_code) do
      root = Tmp.mkdir!("v104-proto-#{name}")
      ebin = &Path.join(root, "_build/prod/lib/#{&1}/ebin")

      Beams.compile!(ebin.("proto_lib"), [
        {"proto.ex",
         """
         defprotocol MyEnumV104 do
           def reduce(enumerable, acc, fun)
         end

         defimpl MyEnumV104, for: List do
           def reduce([], acc, _fun), do: acc
           def reduce([h | t], acc, fun), do: reduce(t, fun.(h, acc), fun)
         end
         """}
      ])

      ExUnit.CaptureIO.capture_io(:stderr, fn ->
        Beams.compile!(ebin.("db_conn"), [
          {"db_conn.ex",
           """
           defmodule DBConnV104.Danger do
             def vulnerable_query(x), do: x
           end

           defmodule DBConnV104.PrepareStream do
             defstruct [:conn, :query]
           end

           defimpl MyEnumV104, for: DBConnV104.PrepareStream do
             def reduce(stream, acc, _fun) do
               _ = DBConnV104.Danger.vulnerable_query(stream)
               acc
             end
           end

           defimpl Enumerable, for: DBConnV104.PrepareStream do
             def count(_stream), do: {:error, __MODULE__}
             def member?(_stream, _val), do: {:error, __MODULE__}
             def slice(_stream), do: {:error, __MODULE__}

             def reduce(stream, {:cont, acc}, _fun) do
               _ = DBConnV104.Danger.vulnerable_query(stream)
               {:done, acc}
             end
           end
           """}
        ])
      end)

      Beams.compile!(ebin.("finch"), [
        {"finch.ex",
         """
         defmodule FinchProtoV104.RequestStream do
           def new(stream), do: MyEnumV104.reduce(stream, [], fn x, acc -> [x | acc] end)
           def capture_reduce, do: &MyEnumV104.reduce/3
         end
         """}
      ])

      Beams.compile!(ebin.("app"), [
        {"app.ex",
         """
         defmodule ProtoAppV104.Application do
           @behaviour Application

           @impl true
           def start(_type, args) do
             _ = args
             #{app_extra_code}
             {:ok, self()}
           end

           @impl true
           def stop(_state), do: :ok
         end
         """}
      ])

      Beams.write_app!(ebin.("proto_lib"), "proto_lib")
      Beams.write_app!(ebin.("db_conn"), "db_conn")
      Beams.write_app!(ebin.("finch"), "finch")

      Beams.write_app!(ebin.("app"), "app",
        applications: [:kernel, :stdlib, :elixir, :proto_lib, :db_conn, :finch],
        mod: "Elixir.ProtoAppV104.Application"
      )

      %Workspace{
        root_dir: root,
        project_type: :mix,
        project_name: "app",
        env: :prod,
        otp_release: "27.0",
        root_apps: ["app"],
        root_ebin_dirs: [ebin.("app")],
        packages: %{
          "proto_lib" => %Package{
            name: "proto_lib",
            version: "1.0.0",
            source: :hex,
            scope: :prod,
            otp_app: "proto_lib",
            ebin_dir: ebin.("proto_lib")
          },
          "db_conn" => %Package{
            name: "db_conn",
            version: "2.7.0",
            source: :hex,
            scope: :prod,
            otp_app: "db_conn",
            ebin_dir: ebin.("db_conn")
          },
          "finch" => %Package{
            name: "finch",
            version: "0.19.0",
            source: :hex,
            scope: :prod,
            otp_app: "finch",
            ebin_dir: ebin.("finch")
          }
        }
      }
    end

    defp db_adv do
      target = mfa("Elixir.DBConnV104.Danger", "vulnerable_query", 1)

      adv_opts = [
        summary: "Protocol dispatch test advisory",
        affected_routines: [target]
      ]

      advisory("CVE-2026-99999", "db_conn", adv_opts)
    end

    test "uninstantiated struct defimpl is excluded when app only uses Finch stream" do
      ws = build_protocol_fixture!("uninstantiated", "FinchProtoV104.RequestStream.new(args)")
      {[finding], _ep, _index, _modules, _warnings} = scan_workspace(ws, [db_adv()])

      assert finding.verdict == :unreachable
      assert finding.reason == :function_not_called

      ws_cap =
        build_protocol_fixture!(
          "uninstantiated-cap",
          "FinchProtoV104.RequestStream.capture_reduce()"
        )

      {[f_cap], _, _, _, _} = scan_workspace(ws_cap, [db_adv()])
      assert f_cap.verdict == :unreachable
      assert f_cap.reason == :function_not_called
    end

    test "instantiated-elsewhere struct defimpl via polymorphic protocol is POTENTIALLY REACHABLE across all reporters" do
      ws =
        build_protocol_fixture!(
          "instantiated-elsewhere",
          """
          _stream = %DBConnV104.PrepareStream{conn: :db, query: "SELECT 1"}
          FinchProtoV104.RequestStream.new(args)
          """
        )

      {[finding], _ep, _index, _modules, warnings} = scan_workspace(ws, [db_adv()])

      assert finding.verdict == :potentially_reachable
      assert finding.reason == :unresolved_dynamic_dispatch
      assert finding.reason_detail =~ "protocol dispatch"
      assert Enum.any?(finding.trace, &(&1.kind == :protocol_dispatch))
      assert Enum.any?(warnings, &(&1 =~ "protocol dispatch"))

      refute CallEdge.proven?(%CallEdge{
               from: mfa("Elixir.MyEnumV104", "reduce", 3),
               to: mfa("Elixir.MyEnumV104.DBConnV104.PrepareStream", "reduce", 3),
               kind: :protocol_dispatch
             })

      # Verify consistent [POTENTIALLY REACHABLE] tiering across every reporter and Explain
      report = %ScanReport{
        tool_version: VulnCheck.version(),
        generated_at: "2026-11-30T12:00:00Z",
        duration_ms: 12,
        workspace: ws,
        findings: [finding],
        summary: Summary.from_findings([finding]),
        warnings: warnings
      }

      cfg = %Config{project_dir: ws.root_dir, color: false}

      term = Terminal.render(report, cfg)
      assert term =~ "[POTENTIALLY REACHABLE]"
      refute term =~ "[REACHABLE]"

      md = Markdown.render(report, cfg)
      assert md =~ "### Potentially reachable (1)"
      refute md =~ "### Reachable"

      json_doc = JSONReport.document(report)
      assert json_doc["schema_version"] == "1.0.0"
      [jf] = json_doc["findings"]
      assert jf["verdict"] == "potentially_reachable"
      assert jf["reason"] == "unresolved_dynamic_dispatch"
      assert Enum.any?(jf["trace"], &(&1["kind"] == "protocol_dispatch"))

      sarif_doc = SARIF.document(report, cfg)
      [run] = sarif_doc["runs"]
      [rule] = run["tool"]["driver"]["rules"]
      assert rule["properties"]["precision"] == "medium"
      [res] = run["results"]
      assert res["properties"]["verdict"] == "potentially_reachable"
      [flow] = res["codeFlows"]
      [thread] = flow["threadFlows"]
      assert Enum.any?(thread["locations"], &("protocol_dispatch" in &1["kinds"]))

      cdx_doc = CycloneDX.document(report, cfg)
      [vuln] = cdx_doc["vulnerabilities"]
      assert vuln["analysis"]["state"] == "in_triage"

      vex_doc = OpenVEX.document(report, cfg)
      [stmt] = vex_doc["statements"]
      assert stmt["status"] == "under_investigation"

      gh = GitHub.render(report, cfg)
      assert gh =~ "::warning "
      assert gh =~ "POTENTIALLY REACHABLE"

      [gl] = GitLab.issues(report, cfg)
      assert gl["description"] =~ "[potentially_reachable]"

      explained =
        Explain.format(%{
          query: db_adv().id,
          advisories: [db_adv()],
          local: %{
            workspace: ws,
            findings: [finding],
            visible_findings: [finding],
            outcomes: [
              %{
                advisory_id: db_adv().id,
                package: "db_conn",
                installed_version: "2.7.0",
                status: :affected_version,
                finding: finding,
                filtered: false
              }
            ],
            warnings: []
          },
          warnings: []
        })

      assert explained =~ "POTENTIALLY REACHABLE"
      assert explained =~ "protocol dispatch"
    end

    test "dynamic term construction (:erlang.binary_to_term/1) soundly falls back to POTENTIALLY REACHABLE" do
      ws =
        build_protocol_fixture!(
          "escape-b2t",
          """
          term = :erlang.binary_to_term(args)
          FinchProtoV104.RequestStream.new(term)
          """
        )

      {[finding], _ep, _index, _modules, _warnings} = scan_workspace(ws, [db_adv()])

      assert finding.verdict == :potentially_reachable
      assert finding.reason == :unresolved_dynamic_dispatch
    end

    test "dynamic Kernel.struct/2 soundly falls back to POTENTIALLY REACHABLE" do
      ws =
        build_protocol_fixture!(
          "escape-struct",
          """
          s = Kernel.struct(args, [])
          FinchProtoV104.RequestStream.new(s)
          """
        )

      {[finding], _ep, _index, _modules, _warnings} = scan_workspace(ws, [db_adv()])

      assert finding.verdict == :potentially_reachable
      assert finding.reason == :unresolved_dynamic_dispatch
    end

    test "direct call, statically typed protocol call, impl_for!, and typed Enum.into stay REACHABLE" do
      ws_direct =
        build_protocol_fixture!(
          "direct-impl",
          "MyEnumV104.DBConnV104.PrepareStream.reduce(args, [], fn x, a -> [x | a] end)"
        )

      {[f_direct], _, _, _, _} = scan_workspace(ws_direct, [db_adv()])
      assert f_direct.verdict == :reachable
      assert f_direct.reason == :call_chain_proven

      ws_typed =
        build_protocol_fixture!(
          "typed-struct",
          """
          stream = %DBConnV104.PrepareStream{conn: :db, query: "SELECT 1"}
          MyEnumV104.reduce(stream, [], fn x, a -> [x | a] end)
          """
        )

      {[f_typed], _, _, _, _} = scan_workspace(ws_typed, [db_adv()])
      assert f_typed.verdict == :reachable
      assert f_typed.reason == :call_chain_proven

      ws_impl_for =
        build_protocol_fixture!(
          "typed-impl-for",
          """
          stream = %DBConnV104.PrepareStream{conn: :db, query: "SELECT 1"}
          MyEnumV104.impl_for!(stream).reduce(stream, [], fn x, a -> [x | a] end)
          """
        )

      {[f_impl_for], _, _, _, _} = scan_workspace(ws_impl_for, [db_adv()])
      assert f_impl_for.verdict == :reachable
      assert f_impl_for.reason == :call_chain_proven

      ws_enum_into =
        build_protocol_fixture!(
          "typed-enum-into",
          """
          stream = %DBConnV104.PrepareStream{conn: :db, query: "SELECT 1"}
          Enum.into(stream, [])
          """
        )

      {[f_enum_into], _, _, _, _} = scan_workspace(ws_enum_into, [db_adv()])
      assert f_enum_into.verdict == :reachable
      assert f_enum_into.reason == :call_chain_proven
    end

    test "statically typed List protocol call does not link unrelated struct impl even when struct is live" do
      ws =
        build_protocol_fixture!(
          "typed-list-only",
          """
          _other = %DBConnV104.PrepareStream{conn: :db, query: "SELECT 1"}
          MyEnumV104.reduce([1, 2, 3], [], fn x, a -> [x | a] end)
          """
        )

      {[finding], _ep, _index, _modules, _warnings} = scan_workspace(ws, [db_adv()])
      assert finding.verdict == :unreachable
      assert finding.reason == :function_not_called
    end
  end

  # -- Fix 4: Hex.pm HTTP 429 pacing, retry, circuit breaker, warning coalescing --

  describe "Fix 4: Hex.pm 429 rate-limit handling" do
    test "paced requests respect interval on misses, short-circuit on sustained 429, and serve stale cache" do
      cache_dir = Tmp.mkdir!("v104-hex-429-cache")
      project_dir = Tmp.mkdir!("v104-hex-429-proj")
      cfg = %Config{project_dir: project_dir, cache_dir: cache_dir}

      retired_pkg =
        JSON.encode!(%{
          "name" => "cached_retired",
          "releases" => [
            %{"version" => "0.1.0", "retirement" => %{"reason" => "security", "message" => "old"}}
          ]
        })

      seed_server = HTTPServer.start!(fn _ -> {200, [], retired_pkg} end)

      cached_pkg = %Package{
        name: "cached_retired",
        hex_name: "cached_retired",
        version: "0.1.0",
        source: :hex,
        scope: :prod
      }

      ws_seed = %Workspace{
        root_dir: project_dir,
        project_name: "demo",
        project_type: :mix,
        env: :prod,
        otp_release: "27",
        packages: %{"cached_retired" => cached_pkg}
      }

      assert {[%Advisory{package: "cached_retired"}], []} =
               HexRetired.advisories(ws_seed, cfg, hex_api_url: seed_server.url <> "/hex")

      # Now simulate Hex.pm returning 429 for everything with expired TTL
      limit_server =
        HTTPServer.start!(fn _ -> {429, [{"retry-after", "60"}], "rate limited"} end)

      uncached =
        for i <- 1..6 do
          %Package{
            name: "uncached_#{i}",
            hex_name: "uncached_#{i}",
            version: "1.0.0",
            source: :hex,
            scope: :prod
          }
        end

      ws_all = %{ws_seed | packages: Map.new([cached_pkg | uncached], &{&1.name, &1})}

      limit_opts = [
        hex_api_url: limit_server.url <> "/hex",
        ttl: 0,
        max_concurrency: 2,
        request_interval_ms: 10,
        http_opts: [retries: 1, retry_delay_ms: 1, max_retry_delay_ms: 5]
      ]

      {advisories, warnings} = HexRetired.advisories(ws_all, cfg, limit_opts)

      # Stale cached retirement still surfaced; all 6 uncached 429s coalesced into 1 warning
      assert [%Advisory{package: "cached_retired"}] = advisories
      assert [warning] = warnings
      assert warning =~ "HTTP 429"
      assert warning =~ "6 package(s)"
      assert length(HTTPServer.requests(limit_server)) < 8
    end
  end

  # -- Cache v5 & BeamCodec schema validation ----------------------------------

  describe "BEAM cache v5 invalidation and BeamCodec round-trip" do
    test "v4 cache entries miss and v5 summaries round-trip new fields safely" do
      cfg = %Config{project_dir: Tmp.mkdir!("v104-c-proj"), cache_dir: Tmp.mkdir!("v104-c-dir")}
      assert String.ends_with?(Cache.beam_dir(cfg), "/beam-v5")

      sha = Cache.sha256("v104-beam-test")
      path = Path.join(Cache.beam_dir(cfg), sha <> ".etf")
      File.mkdir_p!(Path.dirname(path))
      File.write!(path, :erlang.term_to_binary({:vulncheck_beam, 4, sha, {{}, {}}}))
      assert :miss = Cache.get_beam(cfg, sha)

      a = mfa("Elixir.V104A", "run", 1)
      b = mfa("Elixir.V104B", "exec", 1)

      summary = %VulnCheck.Types.ModuleSummary{
        module: "Elixir.V104A",
        source_file: "lib/a.ex",
        sha256: sha,
        has_debug_info: true,
        edges: [%CallEdge{from: a, to: b, file: "lib/a.ex", line: 10, kind: :protocol_dispatch}],
        activation_refs: [{a, "Elixir.V104B", "lib/a.ex", 11}],
        typed_calls: [{a, b, ["Elixir.List"], false, "lib/a.ex", 12}]
      }

      assert :ok = Cache.put_beam(cfg, sha, summary)
      assert {:ok, ^summary} = Cache.get_beam(cfg, sha)

      {strings, packed} = BeamCodec.pack(summary)
      assert tuple_size(packed) == 18
      assert BeamCodec.valid?(strings, packed)
    end
  end
end

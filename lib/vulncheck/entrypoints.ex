defmodule VulnCheck.Entrypoints do
  @moduledoc """
  Synthesizes the BEAM execution model of a workspace: the roots of the
  reachability analysis and the indirect edges created by OTP, frameworks
  and configuration.

  Roots:

    * `start/2` of every application callback module that boots
      (`:application_start`),
    * every public function of the project when it is a library without an
      application callback, or when no compiled `.app` file is available
      (`:library_export`),
    * start functions and callbacks of modules named in `config/*.exs`
      (`:entrypoint`),
    * protocol handlers of active network daemons (`:daemon`): servers
      (`bandit`, `cowboy`, `ranch`, `thousand_island`, `grpc`, ...) whose
      application starts at boot or that the project names, and the cluster
      message handlers of `phoenix_pubsub` when the project starts a PubSub,
    * `extra_entrypoints` from the configuration (`:extra`).

  Protocol clients (`mint`, `gun`, `finch`) contribute conditional roots
  (`client_roots`): the functions that process data received from servers.
  The solver only uses them once a function of the client package is
  reachable, that is, once the project opens connections with it.

  Roots the project does not call itself carry an activation hop
  (`VulnCheck.Types.Entrypoint`): a daemon's protocol handlers point to the
  project function that starts the daemon (or one depending on it, such as
  `Bandit` for `thousand_island`), else to the `.app` file whose boot tree
  starts it; modules of dependencies named in the configuration point to
  the configuration line.
  """

  alias VulnCheck.Beam.CallGraph
  alias VulnCheck.Config
  alias VulnCheck.Entrypoints.{Adapters, Behaviours, OtpApp}
  alias VulnCheck.Types.{Entrypoint, EntrypointModel, MFA, ModuleSummary, TraceHop, Workspace}

  @daemon_packages ~w(bandit cowboy cowboy_telemetry cowlib grpc phoenix_pubsub plug_cowboy ranch
                      thousand_island)
  @daemon_behaviours ~w(ranch_protocol cowboy_stream cowboy_handler cowboy_websocket cowboy_middleware
                        Elixir.ThousandIsland.Handler Elixir.Bandit.HTTPTransport Elixir.WebSock)
  @daemon_modules %{
    "Elixir.Bandit" => "bandit",
    "Elixir.Plug.Cowboy" => "plug_cowboy",
    "cowboy" => "cowboy",
    "ranch" => "ranch",
    "Elixir.ThousandIsland" => "thousand_island",
    "Elixir.GRPC.Server.Supervisor" => "grpc",
    "Elixir.Phoenix.PubSub" => "phoenix_pubsub"
  }

  # Daemons that only run when the project starts them: phoenix_pubsub
  # boots with an empty supervisor, and only a PubSub started in the
  # project's supervision tree joins the cluster.
  @started_by_project ~w(phoenix_pubsub)

  # Cluster message handlers: GenServer `handle_info/2` callbacks of the
  # package receive what other nodes broadcast.
  @message_daemons ~w(phoenix_pubsub)
  @genserver_behaviours ~w(Elixir.GenServer gen_server)

  # Functions of protocol clients that process data received from servers
  # (module => function names, any arity).
  @protocol_clients %{
    "mint" => %{
      "Elixir.Mint.HTTP" => ~w(stream recv),
      "Elixir.Mint.HTTP1" => ~w(stream recv),
      "Elixir.Mint.HTTP2" => ~w(stream recv)
    },
    "gun" => %{
      "gun_http" => ~w(handle),
      "gun_http2" => ~w(handle),
      "gun_ws" => ~w(handle)
    },
    "finch" => %{
      "Elixir.Finch.HTTP2.Pool" => ~w(connected connected_read_only disconnected)
    }
  }

  @doc "Packages treated as network-facing daemons."
  @spec daemon_packages() :: [String.t()]
  def daemon_packages, do: @daemon_packages

  @doc "Protocol client packages whose receive functions become roots once they are used."
  @spec protocol_clients() :: [String.t()]
  def protocol_clients, do: @protocol_clients |> Map.keys() |> Enum.sort()

  @doc """
  Builds the entrypoint model and returns the call graph extended with the
  synthetic edges.
  """
  @spec build(Workspace.t(), CallGraph.t(), Config.t() | nil) ::
          {EntrypointModel.t(), CallGraph.t()}
  def build(%Workspace{} = workspace, %CallGraph{} = graph, config \\ nil) do
    otp = OtpApp.analyze(workspace)
    adapters = Adapters.resolve(workspace, graph.modules, config)
    started = MapSet.new(otp.started)
    daemons = active_daemons(workspace, graph, started)
    activations = daemon_activations(workspace, graph, otp, daemons)

    roots =
      (application_roots(otp) ++
         library_roots(otp, graph) ++
         config_roots(adapters, graph) ++
         daemon_roots(daemons, activations, graph) ++ extra_roots(config, workspace, graph))
      |> Enum.uniq_by(& &1.mfa)

    configured =
      Enum.uniq(adapters.config_refs ++ Enum.flat_map(adapters.configured, &elem(&1, 1)))

    clients = client_roots(workspace, graph)
    synthetic = synthesize(graph, roots, clients, configured, adapters.config_dynamic?)

    model = %EntrypointModel{
      roots: roots,
      synthetic_edges: synthetic.edges,
      started_otp_apps: otp.started,
      active_daemon_packages: daemons,
      configured_adapters: adapters.configured,
      inactive_adapter_packages: adapters.inactive,
      resolved_dynamic_modules: synthetic.resolved_dynamic_modules,
      resolved_dynamic_calls: synthetic.resolved_dynamic_calls,
      client_roots: clients,
      active_plug_parsers: synthetic.active_plug_parsers,
      boot_tree_known: otp.boot_tree_known,
      untracked_fun_sources: adapters.untracked_fun_sources,
      config_atoms_constructed: adapters.config_dynamic_modules?,
      artifact_issues:
        for(
          {package, app} <- otp.missing_packages,
          do: {package, "missing compiled .app for #{app} in the boot tree"}
        ),
      notes: otp.notes ++ adapters.notes
    }

    {model, apply_synthetic(graph, synthetic)}
  end

  # Framework rules read configurations and module names, which only count
  # when written in reachable code: `Plug.Parsers` options inside
  # `Plug.Debugger` must not enable parsers for the whole application, and a
  # Tesla middleware that only names itself is not part of any stack. The
  # rules start from nothing reachable and are recomputed from what the
  # graph reaches until nothing new is reached (the least fixpoint). If that
  # takes too many rounds, the rules fall back to every configuration and
  # name in the code, which over-approximates.
  @refine_rounds 10
  @refined_modules ["Elixir.Plug.Parsers", "Elixir.Tesla"]

  defp synthesize(graph, roots, clients, configured, config_dynamic?) do
    if needs_refinement?(graph) do
      grow(graph, roots, clients, configured, config_dynamic?, MapSet.new(), nil, @refine_rounds)
    else
      Behaviours.synthesize(graph,
        configured_modules: configured,
        config_dynamic: config_dynamic?
      )
    end
  end

  defp needs_refinement?(%CallGraph{modules: modules} = graph) do
    Enum.any?(@refined_modules, &CallGraph.module?(graph, &1)) or
      CallGraph.module?(graph, "Elixir.Phoenix.Router") or
      Enum.any?(modules, fn {_name, %ModuleSummary{behaviours: behaviours, attributes: attrs}} ->
        "Elixir.Phoenix.Controller" in behaviours or Map.has_key?(attrs, "__impl__")
      end)
  end

  defp grow(graph, _roots, _clients, configured, config_dynamic?, _reachable, _previous, 0),
    do:
      Behaviours.synthesize(graph,
        configured_modules: configured,
        config_dynamic: config_dynamic?
      )

  defp grow(graph, roots, clients, configured, config_dynamic?, reachable, previous, rounds) do
    synthetic =
      Behaviours.synthesize(graph,
        reachable: reachable,
        configured_modules: configured,
        config_dynamic: config_dynamic?
      )

    if previous != nil and synthetic.state == previous.state do
      synthetic
    else
      next =
        graph
        |> apply_synthetic(synthetic)
        |> reachable_with_clients(roots, clients)

      grow(graph, roots, clients, configured, config_dynamic?, next, synthetic, rounds - 1)
    end
  end

  defp apply_synthetic(graph, synthetic) do
    graph
    |> CallGraph.remove_edges(synthetic.suppressed_edges)
    |> CallGraph.add_edges(synthetic.edges)
  end

  defp reachable_with_clients(graph, roots, []), do: CallGraph.reachable(graph, roots)

  defp reachable_with_clients(graph, roots, clients) do
    package_of = Map.new(graph.modules, fn {name, summary} -> {name, summary.package} end)
    expand_clients(graph, CallGraph.reachable(graph, roots), clients, package_of)
  end

  defp expand_clients(graph, reachable, clients, package_of) do
    reachable_pkgs =
      reachable
      |> Enum.flat_map(fn %MFA{module: mod} ->
        case Map.fetch(package_of, mod) do
          {:ok, pkg} when is_binary(pkg) -> [pkg]
          _ -> []
        end
      end)
      |> MapSet.new()

    fresh =
      for %Entrypoint{mfa: mfa, source: pkg} <- clients,
          MapSet.member?(reachable_pkgs, pkg),
          not MapSet.member?(reachable, mfa),
          do: mfa

    if fresh == [] do
      reachable
    else
      expanded = MapSet.union(reachable, CallGraph.reachable(graph, fresh))
      expand_clients(graph, expanded, clients, package_of)
    end
  end

  defp application_roots(otp) do
    for {app, module} <- Enum.sort(otp.app_modules) do
      %Entrypoint{
        mfa: %MFA{module: module, function: "start", arity: 2},
        kind: :application_start,
        source: "#{app}.app"
      }
    end
  end

  defp library_roots(otp, graph) do
    if otp.root_has_mod and otp.root_files_known do
      []
    else
      for summary <- project_modules(graph),
          {function, arity} <- summary.exports,
          function not in ["module_info", "__info__"] do
        %Entrypoint{
          mfa: %MFA{module: summary.module, function: function, arity: arity},
          kind: :library_export,
          source: summary.source_file || summary.module
        }
      end
    end
  end

  defp config_roots(adapters, graph) do
    module_roots =
      for ref <- Enum.uniq(adapters.config_refs),
          {:ok, summary} <- [Map.fetch(graph.modules, ref)],
          mfa <- Behaviours.entry_functions(summary) do
        activation = config_activation(summary, Map.get(adapters.config_sites, ref))
        %Entrypoint{mfa: mfa, kind: :entrypoint, source: "config", activation: activation}
      end

    mfa_roots =
      for {%MFA{} = mfa, file, line} <- adapters.config_mfas,
          {:ok, summary} <- [Map.fetch(graph.modules, mfa.module)],
          fa = {mfa.function, mfa.arity},
          fa in summary.functions or fa in summary.exports do
        activation = config_activation_for_mfa(summary, mfa, {file, line})
        %Entrypoint{mfa: mfa, kind: :entrypoint, source: "config", activation: activation}
      end

    module_roots ++ mfa_roots
  end

  defp config_activation(%ModuleSummary{package: nil}, _site), do: nil

  defp config_activation(%ModuleSummary{module: module}, site) do
    {file, line} = site || {nil, nil}

    %TraceHop{
      mfa: nil,
      file: file,
      line: line,
      kind: :config_activation,
      note: "the configuration names #{MFA.display_module(module)}"
    }
  end

  defp config_activation_for_mfa(%ModuleSummary{package: nil}, _mfa, _site), do: nil

  defp config_activation_for_mfa(%ModuleSummary{}, %MFA{} = mfa, {file, line}) do
    %TraceHop{
      mfa: nil,
      file: file,
      line: line,
      kind: :config_activation,
      note: "the configuration names #{MFA.format(mfa)}"
    }
  end

  defp daemon_roots(daemons, activations, graph) do
    daemons = MapSet.new(daemons)

    for summary <- graph.modules |> Map.values() |> Enum.sort_by(& &1.module),
        MapSet.member?(daemons, summary.package),
        {function, arity} <- daemon_handlers(summary) do
      %Entrypoint{
        mfa: %MFA{module: summary.module, function: function, arity: arity},
        kind: :daemon,
        source: summary.package,
        activation: Map.get(activations, summary.package)
      }
    end
  end

  defp daemon_handlers(%ModuleSummary{package: package} = summary)
       when package in @message_daemons do
    if Enum.any?(summary.behaviours, &(&1 in @genserver_behaviours)),
      do: Enum.filter(summary.exports, &(&1 == {"handle_info", 2})),
      else: []
  end

  defp daemon_handlers(%ModuleSummary{} = summary) do
    if Enum.any?(summary.behaviours, &(&1 in @daemon_behaviours)),
      do:
        Enum.reject(summary.exports, fn {function, _} -> function in ["module_info", "__info__"] end),
      else: []
  end

  defp client_roots(workspace, graph) do
    production = workspace |> Workspace.prod_packages() |> MapSet.new(& &1.name)

    for {package, receivers} <- Enum.sort(@protocol_clients),
        MapSet.member?(production, package),
        {module, functions} <- Enum.sort(receivers),
        {:ok, %ModuleSummary{package: ^package} = summary} <- [Map.fetch(graph.modules, module)],
        {function, arity} <- summary.exports,
        function in functions do
      %Entrypoint{
        mfa: %MFA{module: module, function: function, arity: arity},
        kind: :protocol_client,
        source: package
      }
    end
  end

  defp extra_roots(%Config{extra_entrypoints: extra} = config, workspace, graph)
       when is_list(extra) do
    for %MFA{} = mfa <- extra do
      activation =
        case Map.fetch(graph.modules, mfa.module) do
          {:ok, %ModuleSummary{package: package}} when is_binary(package) ->
            %TraceHop{
              mfa: nil,
              file: config_file(config, workspace),
              kind: :config_activation,
              note: "extra_entrypoints lists #{MFA.format(mfa)}"
            }

          _ ->
            nil
        end

      %Entrypoint{mfa: mfa, kind: :extra, source: "configuration", activation: activation}
    end
  end

  defp extra_roots(_config, _workspace, _graph), do: []

  defp config_file(%Config{config_file: file}, %Workspace{root_dir: root}) when is_binary(file),
    do: Path.relative_to(file, root)

  defp config_file(_config, _workspace), do: nil

  # Why the protocol handlers of each active daemon package run: the project
  # function that names the daemon's module (preferring application `start/2`
  # callbacks), or one naming a daemon that depends on the package, or the
  # boot tree of the project's application.
  defp daemon_activations(workspace, graph, otp, daemons) do
    starters = otp.app_modules |> Map.values() |> MapSet.new()

    direct =
      for summary <- project_modules(graph),
          {caller, ref, file, line} <- summary.module_refs,
          package = Map.get(@daemon_modules, ref),
          package in daemons do
        {package, {caller, ref, file, line}}
      end
      |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
      |> Map.new(fn {package, sites} ->
        {package,
         Enum.min_by(sites, fn {caller, _ref, file, line} ->
           start? = caller.function == "start" and MapSet.member?(starters, caller.module)
           {not start?, file || "", line || 0, MFA.format(caller)}
         end)}
      end)

    Map.new(daemons, fn package ->
      {package, daemon_activation(workspace, direct, package)}
    end)
  end

  defp daemon_activation(workspace, direct, package) do
    case Map.fetch(direct, package) do
      {:ok, site} ->
        site_hop(site, "starts #{display(site)}")

      :error ->
        runner =
          direct
          |> Enum.sort()
          |> Enum.find(fn {starter, _site} ->
            Map.has_key?(dependency_closure(workspace, starter), package)
          end)

        case runner do
          {_starter, site} -> site_hop(site, "starts #{display(site)}, which runs #{package}")
          nil -> boot_hop(workspace, package)
        end
    end
  end

  defp site_hop({caller, _ref, file, line}, note),
    do: %TraceHop{mfa: caller, file: file, line: line, kind: :daemon_activation, note: note}

  defp display({_caller, ref, _file, _line}), do: MFA.display_module(ref)

  defp boot_hop(%Workspace{} = workspace, package) do
    {app, file} =
      Enum.find_value(workspace.root_apps, {nil, nil}, fn app ->
        Enum.find_value(workspace.root_ebin_dirs, fn dir ->
          path = Path.join(dir, "#{app}.app")
          if File.regular?(path), do: {app, Path.relative_to(path, workspace.root_dir)}
        end)
      end)

    note =
      if app,
        do: "the #{app} application starts #{package} at boot",
        else: "#{package} is started at boot"

    %TraceHop{mfa: nil, file: file, kind: :daemon_activation, note: note}
  end

  defp dependency_closure(%Workspace{packages: packages}, name) do
    walk_deps([name], packages, %{})
  end

  defp walk_deps([], _packages, seen), do: seen

  defp walk_deps([name | rest], packages, seen) do
    if Map.has_key?(seen, name) do
      walk_deps(rest, packages, seen)
    else
      deps =
        case Map.get(packages, name) do
          %{deps: deps} -> deps
          nil -> []
        end

      walk_deps(deps ++ rest, packages, Map.put(seen, name, true))
    end
  end

  defp active_daemons(workspace, graph, started) do
    present =
      workspace
      |> Workspace.prod_packages()
      |> Enum.map(& &1.name)
      |> MapSet.new()

    by_app = OtpApp.packages_by_app(workspace)

    started_daemons =
      for app <- started,
          %{name: name} <- [Map.get(by_app, app)],
          name in @daemon_packages,
          name not in @started_by_project,
          do: name

    referenced =
      for summary <- project_modules(graph),
          {_caller, ref, _file, _line} <- summary.module_refs,
          package = Map.get(@daemon_modules, ref),
          do: package

    (started_daemons ++ referenced)
    |> Enum.filter(&MapSet.member?(present, &1))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp project_modules(%CallGraph{modules: modules}) do
    modules
    |> Map.values()
    |> Enum.filter(fn %ModuleSummary{package: package} -> is_nil(package) end)
    |> Enum.sort_by(& &1.module)
  end
end

#pragma once

#include "customio/console_output.hpp"
#include "handlers/install_config_manager.hpp"
#include "handlers/signal_handlers/signal_handler_base.hpp"
#include "util/my_logging.hpp" // IWYU pragma: keep
#include <boost/json.hpp>

namespace certctrl {
namespace signal_handlers {

/**
 * Handler for "cert.updated" signals.
 * Fetches and installs updated certificates and their wrapped materials.
 */
class CertUpdatedHandler : public ISignalHandler {
private:
  std::shared_ptr<InstallConfigManager> config_manager_;
  customio::ConsoleOutput &output_hub_;
  src::severity_logger<trivial::severity_level> lg;

public:
  CertUpdatedHandler(std::shared_ptr<InstallConfigManager> config_manager,
                     customio::ConsoleOutput &output_hub)
      : config_manager_(std::move(config_manager)), output_hub_(output_hub) {}

  std::string signal_type() const override { return "cert.updated"; }

  boost::asio::awaitable<monad::MyResult<void>>
  handle_awaitable(const ::data::DeviceUpdateSignal &signal) override {
    if (!config_manager_) {
      BOOST_LOG_SEV(lg, trivial::warning)
          << "CertUpdatedHandler missing InstallConfigManager; skipping signal";
      co_return monad::MyResult<void>::Ok();
    }
    BOOST_LOG_SEV(lg, trivial::info) << "Handling " << signal.type << " signal: "
                                   << boost::json::serialize(signal.ref);
    co_return co_await config_manager_->apply_copy_actions_for_signal(signal);
  }
};

// Wrap readiness is actionable on its own: do not run the post-update hook
// before the newly available certificate materials have been installed.
class CertWrapReadyHandler final : public CertUpdatedHandler {
public:
  using CertUpdatedHandler::CertUpdatedHandler;
  std::string signal_type() const override { return "cert.wrap_ready"; }
};

} // namespace signal_handlers
} // namespace certctrl

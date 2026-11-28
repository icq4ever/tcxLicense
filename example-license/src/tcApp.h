// =============================================================================
// example-license - tcxLicense demo
// =============================================================================

#pragma once

#include <TrussC.h>
#include "tcxLicense.h"

using namespace tc;

class tcApp : public App {
public:
    void setup() override;
    void update() override;
    void draw() override;

    void keyPressed(int key) override;

private:
    void issueDemoLicense();

    tcx::License license_;
    tc::EventListener lockedListener_;
    std::string message_;
};

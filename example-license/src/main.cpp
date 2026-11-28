#include "tcApp.h"

int main() {
    tc::WindowSettings settings;
    settings.setSize(900, 520);
    settings.setTitle("tcxLicense Example");

    return TC_RUN_APP(tcApp, settings);
}

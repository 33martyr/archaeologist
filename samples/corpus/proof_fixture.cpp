// Ground-truth Proof Fixture (`ProofFixture.dll`) for Archaeologist v4 evaluation.
// Contains:
//  - Class with private fields (`CReactor`)
//  - Constructor & Destructor
//  - Getter & Setter
//  - Arithmetic operations
//  - if / else condition
//  - Loop
//  - Function calling another function

#include <cstdint>

namespace proof {

class CReactor {
public:
    CReactor(int32_t initial_power, int32_t max_power)
        : power_(initial_power), max_power_(max_power), cycles_(0) {}

    virtual ~CReactor() {
        power_ = 0;
        cycles_ = 0;
    }

    // Getter
    virtual int32_t GetPower() const {
        return power_;
    }

    // Setter with if/else clamping
    virtual void SetPower(int32_t new_power) {
        if (new_power > max_power_) {
            power_ = max_power_;
        } else if (new_power < 0) {
            power_ = 0;
        } else {
            power_ = new_power;
        }
    }

    // Arithmetic + loop
    virtual int32_t RunCycles(int32_t count, int32_t step) {
        int32_t total = power_;
        int32_t i = 0;
        while (i < count) {
            total += (step * 2) + i;
            ++i;
        }
        cycles_ += count;
        power_ = total;
        return total;
    }

private:
    int32_t power_;
    int32_t max_power_;
    int32_t cycles_;
};

// Free helper function with arithmetic + if/else
__declspec(noinline) int32_t ScaleOutput(int32_t value, int32_t factor) {
    int32_t scaled = (value * factor) + 15;
    if (scaled > 500) {
        return scaled - 50;
    } else {
        return scaled + 25;
    }
}

} // namespace proof

// Exported function calling another function (`ScaleOutput`) and exercising `CReactor`
extern "C" __declspec(dllexport) int32_t EvaluateReactor(int32_t init_p, int32_t cycles, int32_t factor) {
    auto* r = new proof::CReactor(init_p, 1000);
    r->SetPower(init_p + 20);
    int32_t p = r->GetPower();
    int32_t after = r->RunCycles(cycles, 3);
    int32_t result = proof::ScaleOutput(p + after, factor);
    delete r;
    return result;
}

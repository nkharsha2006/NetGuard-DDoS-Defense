
"""
Live Feature Model Audit
DDoS Protection System for Cloud-Based Infrastructure

Audits 13 previously captured live Wi-Fi windows using
the trained Random Forest and SVC models.

Displays:
- Predictions from both models
- Random Forest ATTACK and BENIGN probabilities
- SVC decision score and favored class
- Model agreement
- Prediction summary

This script does not capture packets, retrain models,
or modify datasets.
"""

from ml_inference import MLInferenceEngine


LIVE_WINDOWS = [
    [1, 339.0312194824219, 3, 2, 14747.904360056258, 185823.59493670886, 17.0, 0, 5, 0],
    [1, 897526.9794464111, 8, 5, 14.484244259730573, 7722.330535707123, 503.07142857142856, 0, 13, 0],
    [5, 2633140.1348114014, 37, 35, 28.928851390314975, 2949.3420709724383, 183.27350490196076, 4, 66, 0],
    [3, 110727.071762762, 41, 64, 390.46822672682106, 114210.0019477097, 327.437908496732, 2, 100, 0],
    [1, 40037116.050720215, 10, 7, 0.42460600754719424, 12.688226578469099, 29.555555555555557, 0, 17, 0],
    [1, 26209156.99005127, 13, 19, 1.220947320516523, 112.97578175154453, 89.75757575757575, 0, 32, 0],
    [1, 20033082.962036133, 8, 6, 0.6988440085098645, 22.76234770574987, 32.0, 0, 14, 0],
    [1, 24592494.010925293, 7, 7, 0.569279390442442, 22.852501244905447, 42.13333333333333, 0, 14, 0],
    [1, 20116031.885147095, 8, 6, 0.6959623090643966, 22.66848663809749, 32.0, 0, 14, 0],
    [3, 6250181.992848714, 27, 21, 97.38715659478656, 4942.302127534982, 185.8296296296296, 0, 44, 0],
    [1, 86709.02252197266, 1, 1, 23.065650399797626, 11.532825199898813, 0.6666666666666666, 0, 2, 0],
    [2, 265067.458152771, 2, 2, 7.549203278755368, 3.774601639377684, 0.6666666666666666, 0, 4, 0],
    [1, 15377.998352050781, 1, 1, 130.05593798449613, 65.02796899224806, 0.6666666666666666, 0, 2, 0],
]


FEATURE_NAMES = [
    "flow_count",
    "flow_duration_mean",
    "total_fwd_packets_sum",
    "total_backward_packets_sum",
    "flow_packets_per_second_mean",
    "flow_bytes_per_second_mean",
    "packet_length_mean",
    "syn_flag_count_sum",
    "ack_flag_count_sum",
    "rst_flag_count_sum",
]


def main():

    print("\n==============================================")
    print("          LIVE FEATURE MODEL AUDIT")
    print("==============================================")
    print("Total live windows:", len(LIVE_WINDOWS))

    engine = MLInferenceEngine()

    prediction_counts = {
        "Random Forest": {"BENIGN": 0, "ATTACK": 0},
        "SVC": {"BENIGN": 0, "ATTACK": 0},
    }

    agreement_counts = {
        "AGREE": 0,
        "DISAGREE": 0,
    }

    for index, values in enumerate(LIVE_WINDOWS, start=1):

        features = dict(zip(FEATURE_NAMES, values))

        results = engine.predict(features)

        rf_result = results["Random Forest"]
        svc_result = results["SVC"]

        rf_prediction = rf_result["prediction"]
        svc_prediction = svc_result["prediction"]

        prediction_counts["Random Forest"][rf_prediction] += 1
        prediction_counts["SVC"][svc_prediction] += 1

        if rf_prediction == svc_prediction:
            agreement = "AGREE"
            agreement_counts["AGREE"] += 1
        else:
            agreement = "DISAGREE"
            agreement_counts["DISAGREE"] += 1

        print("\n==============================================")
        print(f"                 LIVE WINDOW {index}")
        print("==============================================")

        print("\nFEATURE VALUES")

        for name, value in features.items():
            print(f"{name:35s}: {value:.6f}")

        print("\nRANDOM FOREST")
        print("----------------------------------------------")

        print(f"Prediction: {rf_prediction}")
        print(f"Status: {rf_result['status']}")

        print(
            "ATTACK probability: "
            f"{rf_result['attack_probability'] * 100:.2f}%"
        )

        print(
            "BENIGN probability: "
            f"{rf_result['benign_probability'] * 100:.2f}%"
        )

        print("\nSVC")
        print("----------------------------------------------")

        print(f"Prediction: {svc_prediction}")
        print(f"Status: {svc_result['status']}")

        print(
            "Decision score: "
            f"{svc_result['decision_score']:+.6f}"
        )

        print(
            "Decision score favors: "
            f"{svc_result['decision_score_favors']}"
        )

        print("\nMODEL AGREEMENT")
        print("----------------------------------------------")
        print(agreement)

    print("\n==============================================")
    print("             FINAL AUDIT SUMMARY")
    print("==============================================")

    for model_name, counts in prediction_counts.items():

        print(f"\n{model_name}")
        print("----------------------------------------------")
        print("BENIGN predictions:", counts["BENIGN"])
        print("ATTACK predictions:", counts["ATTACK"])

    print("\nMODEL AGREEMENT")
    print("----------------------------------------------")
    print("Both models agree:", agreement_counts["AGREE"])
    print("Models disagree:", agreement_counts["DISAGREE"])

    print("\n==============================================")
    print("Audit completed.")
    print("No models or datasets were modified.")
    print("These are previously captured live windows.")
    print("==============================================")


if __name__ == "__main__":
    main()

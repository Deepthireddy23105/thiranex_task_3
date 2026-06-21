from __future__ import annotations

import argparse

from phishing_detector import format_evaluation, load_dataset, predict_email, train_and_evaluate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train a phishing email classifier using text and URL-style features."
    )
    parser.add_argument("--data", default="dataset.csv", help="CSV file with label,email columns.")
    parser.add_argument("--predict", help="Optional email text to classify after training.")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    emails, labels = load_dataset(args.data)
    model, evaluation, _ = train_and_evaluate(emails, labels)

    print(format_evaluation(evaluation))

    if args.predict:
        prediction = predict_email(model, args.predict)
        print()
        print(f"Prediction: {prediction}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

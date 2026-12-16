from __future__ import annotations

import csv
import json
import random
from collections import Counter
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from nlp_engine.evaluation.split_manifest import record_or_verify_manifest

ROOT = Path(__file__).resolve().parents[2]

SOURCE = ROOT / "nlp_engine/datasets/intent_v2.csv"
DATASET = ROOT / "nlp_engine/datasets/domain_v1.csv"
MODEL = ROOT / "nlp_engine/models/domain_v1.joblib"
CONFIG = ROOT / "nlp_engine/models/domain_v1_config.json"
REPORT = ROOT / "nlp_engine/evaluation/domain_v1_evaluation.json"
MANIFEST = ROOT / "nlp_engine/evaluation/domain_v1_test_manifest.json"

CYBER = "CYBERSECURITY"
OOD = "OUT_OF_DOMAIN"

OUTSIDE_EXAMPLES = [
    # General education
    "Explain how photosynthesis works.",
    "What causes the seasons to change?",
    "Describe the process of cellular respiration.",
    "How does the human digestive system work?",
    "Explain the difference between atoms and molecules.",
    "What is the theory of relativity?",
    "How do earthquakes happen?",
    "Why is the ocean salty?",
    "Explain how the water cycle works.",
    "What are the main layers of the atmosphere?",
    "How does natural selection work?",
    "What is the difference between mass and weight?",
    "Explain how sound travels through air.",
    "Why do metals expand when heated?",
    "How are fossils formed?",
    "What causes the northern lights?",
    "Explain how plants absorb nutrients.",
    "How does the human circulatory system work.",

    # General programming and software development
    "Write a Python function to sort a list of numbers.",
    "How do I reverse a string in JavaScript?",
    "Explain object oriented programming in C#.",
    "Create a simple calculator using Java.",
    "How can I center a div using CSS?",
    "Explain the difference between lists and tuples in Python.",
    "How do I read a CSV file with pandas?",
    "Write a SQL query to calculate average sales.",
    "How do I create a REST API with Flask?",
    "Explain recursion using a simple example.",
    "How can I debug a React component?",
    "Write a program that converts Celsius to Fahrenheit.",
    "How do I sort objects by date in Java?",
    "Explain the difference between an array and a linked list.",
    "How can I connect a website to a PostgreSQL database?",
    "Create a basic HTML registration form.",
    "How do I install a Python package?",
    "Explain asynchronous programming in JavaScript.",

    # Everyday technology
    "How can I improve my laptop battery life?",
    "Which laptop is best for university students?",
    "Explain the difference between OLED and LCD displays.",
    "How do I connect a Bluetooth keyboard?",
    "Why is my phone battery draining quickly?",
    "Compare Android phones with iPhones.",
    "How do I transfer photos from my phone to my computer?",
    "What is the best monitor for photo editing?",
    "How can I make my Wi-Fi signal stronger at home?",
    "Explain how wireless charging works.",
    "Which processor is better for video editing?",
    "How do I install a printer on macOS?",
    "Why does my computer run slowly?",
    "How can I recover deleted vacation photos?",
    "Explain the difference between SSD and HDD storage.",
    "Recommend a tablet for reading books.",
    "How do I pair wireless headphones?",
    "What features should I look for in a smart television?",

    # Travel and geography
    "What is the capital of Japan?",
    "Plan a five day vacation in Rome.",
    "What is the best time to visit Switzerland?",
    "How long is the flight from Cairo to London?",
    "Recommend attractions in Istanbul.",
    "What currency is used in South Korea?",
    "Find family friendly activities in Barcelona.",
    "How do I apply for a tourist visa?",
    "What are the most famous museums in Paris?",
    "Plan a weekend trip to Alexandria.",
    "Which countries have the largest populations?",
    "How far is Tokyo from Osaka?",
    "Recommend beaches in Greece.",
    "What should I pack for a winter holiday?",
    "Explain the difference between a visa and a passport.",
    "Where can I see the pyramids in Egypt?",
    "What are popular destinations in Southeast Asia?",
    "Help me plan a road trip through Spain.",

    # Food and cooking
    "How do I make chocolate cake?",
    "Give me a recipe for homemade pizza.",
    "How long should I boil an egg?",
    "What ingredients are needed for lentil soup?",
    "Explain how sourdough bread is made.",
    "Suggest a healthy breakfast with oats.",
    "How do I cook rice without making it sticky?",
    "What can I prepare with chicken and potatoes?",
    "How do I make traditional Egyptian koshari?",
    "Suggest vegetarian meals for dinner.",
    "What is the difference between baking powder and baking soda?",
    "How should I store fresh strawberries?",
    "Give me a recipe for banana pancakes.",
    "How do I prepare homemade pasta?",
    "What spices go well with grilled fish?",
    "How can I make coffee without a machine?",
    "Suggest easy desserts for beginners.",
    "How long does homemade soup last in the refrigerator?",

    # Finance and calculations
    "Calculate the monthly payment on a loan.",
    "Explain the difference between saving and investing.",
    "Convert 250 euros to US dollars.",
    "How do compound interest calculations work?",
    "Create a monthly household budget.",
    "What is the formula for calculating profit margin?",
    "Explain how inflation affects purchasing power.",
    "Calculate the area of a circle with radius five.",
    "What is the difference between a debit and credit card?",
    "How do I calculate the percentage increase in sales?",
    "Explain the basics of mortgage interest.",
    "Convert 75 kilograms to pounds.",
    "How can I track my monthly expenses?",
    "What does gross domestic product measure?",
    "Calculate the average of these numbers: 12, 18, 25.",
    "Explain the difference between fixed and variable costs.",
    "How do exchange rates work?",
    "Create a simple personal savings plan.",

    # Writing and language
    "Write a birthday message for my friend.",
    "Translate this paragraph into French.",
    "Help me write a cover letter for a job.",
    "Summarize the plot of Romeo and Juliet.",
    "Explain the difference between affect and effect.",
    "Write a short poem about the sea.",
    "Give me ideas for a university presentation.",
    "Correct the grammar in this paragraph.",
    "Write a polite email asking to reschedule a meeting.",
    "Explain the meaning of this English idiom.",
    "Suggest names for a small coffee shop.",
    "Write a product description for handmade candles.",
    "Help me prepare for a job interview.",
    "Summarize the history of ancient Egypt.",
    "Create a weekly study timetable.",
    "Explain the difference between formal and informal writing.",
    "Write a short story about a space explorer.",
    "Suggest topics for a school science project.",

    # Sports and entertainment
    "Who won the latest World Cup?",
    "Explain the rules of basketball.",
    "Recommend movies similar to Interstellar.",
    "How many players are on a volleyball team?",
    "What are the benefits of swimming?",
    "Explain the offside rule in football.",
    "Recommend beginner exercises for learning guitar.",
    "Who composed the Four Seasons?",
    "Suggest popular documentary films.",
    "How do tennis scoring rules work?",
    "What are the basic rules of chess?",
    "Recommend books about historical fiction.",
    "How can I improve my running endurance?",
    "Explain the difference between jazz and blues.",
    "What equipment is needed for camping?",
    "Suggest family board games for the weekend.",
    "How do I learn to play the piano?",
    "What are the most popular Olympic sports?",

    # General health and lifestyle information
    "Why is getting enough sleep important?",
    "Suggest a beginner stretching routine.",
    "What foods are good sources of vitamin C?",
    "How much water should an adult drink daily?",
    "Explain the importance of regular exercise.",
    "What are common causes of seasonal allergies?",
    "Suggest healthy snacks for work.",
    "How can I improve my daily sleep schedule?",
    "Explain the difference between aerobic and anaerobic exercise.",
    "What are some ways to reduce everyday stress?",
    "How do muscles recover after exercise?",
    "Suggest a simple walking routine.",
    "What foods contain dietary fiber?",
    "How can I maintain good posture while sitting?",
    "Explain why balanced nutrition matters.",
    "What are the benefits of outdoor activities?",
    "How do I build a consistent morning routine?",
    "Suggest activities to improve flexibility.",

    # General business and productivity
    "How do I create a project timeline?",
    "Suggest ways to improve team communication.",
    "Explain the difference between revenue and profit.",
    "Create an agenda for a weekly team meeting.",
    "How can I organize tasks using a Kanban board?",
    "What makes a good customer service experience?",
    "Help me write a business proposal for a bakery.",
    "Explain the basics of market research.",
    "How do I calculate employee productivity?",
    "Suggest strategies for managing a busy schedule.",
    "What is the purpose of a business plan?",
    "How can a small company improve customer retention?",
    "Create a checklist for organizing an event.",
    "Explain the difference between a manager and a leader.",
    "How do I set measurable project goals?",
    "Suggest ways to reduce meeting time.",
    "What should be included in a sales report?",
    "How can I prepare an effective presentation?",
]


def load_rows():
    with SOURCE.open(encoding="utf-8", newline="") as f:
        source_rows = list(csv.DictReader(f))

    by_intent = {}
    for row in source_rows:
        by_intent.setdefault(row["intent"].strip(), []).append(
            row["text"].strip()
        )

    if len(by_intent) != 9:
        raise ValueError(f"Expected 9 intent classes, found {len(by_intent)}")

    positives = []
    rng = random.Random(2031)

    for intent, examples in sorted(by_intent.items()):
        if len(examples) < 20:
            raise ValueError(f"Not enough examples for {intent}")
        selected = examples.copy()
        rng.shuffle(selected)
        positives.extend(
            {"text": text, "label": CYBER}
            for text in selected[:20]
        )

    if len(OUTSIDE_EXAMPLES) != 180:
        raise ValueError(
            f"Expected 180 OOD examples, found {len(OUTSIDE_EXAMPLES)}"
        )

    negatives = [
        {"text": text.strip(), "label": OOD}
        for text in OUTSIDE_EXAMPLES
    ]

    rows = positives + negatives
    normalized = [r["text"].casefold() for r in rows]

    if len(normalized) != len(set(normalized)):
        raise ValueError("Duplicate domain examples detected")

    rng.shuffle(rows)
    return rows


def main():
    rows = load_rows()

    with DATASET.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(rows)

    counts = Counter(row["label"] for row in rows)
    if counts[CYBER] != counts[OOD]:
        raise ValueError(f"Domain dataset is not balanced: {counts}")

    texts = [row["text"] for row in rows]
    labels = [row["label"] for row in rows]

    train_val_x, test_x, train_val_y, test_y = train_test_split(
        texts,
        labels,
        test_size=0.20,
        random_state=2031,
        stratify=labels,
    )

    train_x, val_x, train_y, val_y = train_test_split(
        train_val_x,
        train_val_y,
        test_size=0.25,
        random_state=2032,
        stratify=train_val_y,
    )

    split_method = (
        "stratified train_test_split: test_size=.20 seed=2031; "
        "validation_size=.25 of train_val seed=2032"
    )

    manifest = record_or_verify_manifest(
        MANIFEST,
        task="domain_v1",
        dataset_records=rows,
        train_records=[
            {"text": x, "label": y}
            for x, y in zip(train_x, train_y)
        ],
        validation_records=[
            {"text": x, "label": y}
            for x, y in zip(val_x, val_y)
        ],
        test_records=[
            {"text": x, "label": y}
            for x, y in zip(test_x, test_y)
        ],
        split_method=split_method,
        seed=2031,
    )

    model = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                strip_accents="unicode",
                ngram_range=(1, 2),
                min_df=1,
                sublinear_tf=True,
                max_features=30000,
            ),
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=3000,
                class_weight="balanced",
                C=2.0,
                random_state=2031,
            ),
        ),
    ])

    model.fit(train_x, train_y)

    validation_predictions = model.predict(val_x)
    test_predictions = model.predict(test_x)

    class_order = [CYBER, OOD]
    report = classification_report(
        test_y,
        test_predictions,
        labels=class_order,
        output_dict=True,
        zero_division=0,
    )

    result = {
        "version": "DOMAIN_V1",
        "dataset": "CyberPulse cybersecurity vs out-of-domain",
        "examples": len(rows),
        "class_distribution": dict(counts),
        "split": {
            "train": len(train_x),
            "validation": len(val_x),
            "test": len(test_x),
        },
        "accuracy": accuracy_score(test_y, test_predictions),
        "precision_macro": precision_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "recall_macro": recall_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "macro_f1": f1_score(
            test_y, test_predictions, average="macro", zero_division=0
        ),
        "validation_accuracy": accuracy_score(
            val_y, validation_predictions
        ),
        "per_class": report,
        "confusion_matrix": confusion_matrix(
            test_y, test_predictions, labels=class_order
        ).tolist(),
        "class_order": class_order,
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
        "limitations": [
            "Project-authored OOD examples; not an independent production benchmark.",
            "Positive examples are sampled from the intent V2 development dataset.",
            "Class probabilities are not calibrated.",
            "The frozen test set must not be used for tuning.",
        ],
    }

    MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL)

    CONFIG.write_text(
        json.dumps(
            {
                "version": "DOMAIN_V1",
                "positive_label": CYBER,
                "negative_label": OOD,
                "decision_threshold": 0.5,
                "classes": class_order,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )

    REPORT.write_text(
        json.dumps(result, indent=2) + "\n",
        encoding="utf-8",
    )

    print("DOMAIN_V1")
    print(json.dumps({
        "examples": len(rows),
        "class_distribution": dict(counts),
        "split": result["split"],
        "accuracy": result["accuracy"],
        "precision_macro": result["precision_macro"],
        "recall_macro": result["recall_macro"],
        "macro_f1": result["macro_f1"],
        "validation_accuracy": result["validation_accuracy"],
        "test_set_frozen": True,
        "test_split_sha256": manifest["test_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()

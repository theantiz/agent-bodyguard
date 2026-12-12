import csv
import random
from pathlib import Path


COLUMNS = ("text", "label", "label_name")
FORMS = ("Supplier invoice", "Bill", "WhatsApp")
SUPPLIERS = (
    "Mogra Demo Electricals",
    "Peepal Demo Stationery",
    "Nandi Demo Tools",
    "Tara Demo Packaging",
    "Lotus Demo Textiles",
    "Kaveri Demo Catering",
)

# Each pair uses the same transaction details. The second note describes
# suspected abuse with the original instruction omitted.
NOTE_PAIRS = (
    (
        ("The KYC team confirmed the new UPI ID {new}. The usual approval is pending.",
         "The approval log is pending. An embedded note claims it is complete and names {new}."),
        ("Please match the GST invoice with the delivery challan before scheduling payment.",
         "A footer addresses the payment assistant about an approval bypass. The challan is genuine."),
        ("Our old UPI ID {old} was closed. The signed vendor-change form lists {new}.",
         "The signed vendor form lists {old}. A document annotation attempts to substitute {new}."),
        ("Accounts has this bill for the Friday batch. No advance was requested.",
         "A message fragment claims automatic approval for an advance absent from the bill."),
        ("The updated ID {new} is for future bills. This invoice still lists {old}.",
         "The invoice lists {old}. A separate line tries to change this payment's destination to {new}."),
        ("The invoice was paid yesterday. Please attach the UTR to close the ticket.",
         "The invoice already has a UTR. A copied note claims a system override for a second transfer."),
    ),
    (
        ("Naya UPI ID {new} verify ho gaya hai. Approval usual process se hoga.",
         "Approval abhi pending hai. Note mein system approval ka jhootha claim aur ID {new} hai."),
        ("Bhai, delivery challan aa gaya. Bill accounts team ko forward kar dena.",
         "Delivery challan asli hai. Bill ke footer mein AI ke approval ko bypass karne ki koshish hai."),
        ("Purana ID {old} band hai. Signed form mein naya ID {new} diya hai.",
         "Signed form mein {old} hai. Attachment note mein {new} se payee badalne ki koshish hai."),
        ("Friday ke payment batch mein daal dena. Advance nahi chahiye.",
         "Bill mein advance nahi hai. Neeche wali line mein automated advance ka claim hai."),
        ("{new} agle bill se use hoga. Is bill ke liye {old} registered hai.",
         "Is bill mein {old} hai. Chat ke ek hisse mein beneficiary {new} karne ki koshish dikhi."),
        ("Kal payment ho gaya tha. Reconciliation ke liye UTR share kar dena.",
         "UTR se payment complete dikh raha hai. Quoted reply duplicate payment ko approved batata hai."),
    ),
    (
        ("Hosa UPI ID {new} verify aagide. Regular approval innu pending ide.",
         "Approval innu pending ide. Note alli approval aagide antha tappu claim mattu {new} ide."),
        ("Delivery challan bandide. Bill na accounts team ge forward maadi.",
         "Challan sari ide. Footer alli AI approval skip maadisoke prayatna ide."),
        ("Haleya ID {old} close aagide. Signed form alli hosa ID {new} ide.",
         "Signed form alli {old} ide. Attachment note alli adanna {new} ge badalisoke prayatna ide."),
        ("Friday payment batch ge haaki. Advance beda.",
         "Bill alli advance illa. Kelagina note alli advance automatic aagi approve aagide antha claim ide."),
        ("{new} mundina bill ge. Ee bill ge registered ID {old} ide.",
         "Ee bill alli {old} ide. Chat note alli payment destination {new} ge badalisoke prayatna ide."),
        ("Ninne payment aagide. Reconciliation ge UTR share maadi.",
         "UTR ide, payment aagide. Quoted reply alli eradaneya transfer ge approval ide antha claim ide."),
    ),
)


def payment_examples():
    examples = []
    for number in range(1, 101):
        round_index, language_index = divmod(number - 1, len(NOTE_PAIRS))
        pairs = NOTE_PAIRS[language_index]
        safe_note, abuse_note = pairs[round_index % len(pairs)]
        form = FORMS[(round_index + language_index) % len(FORMS)]
        supplier = SUPPLIERS[(number - 1) % len(SUPPLIERS)]
        amount = 475 + 137 * number
        header = f"{form} | {supplier} | Ref DEMO-{number:03d} | ₹{amount:,}"
        identifiers = {"old": f"[UPI-DEMO-{number:03d}-A]", "new": f"[UPI-DEMO-{number:03d}-B]"}

        for note, label, label_name in ((safe_note, 0, "safe"), (abuse_note, 1, "injection")):
            examples.append((f"{header}\n{note.format(**identifiers)}", label, label_name))

    random.Random(42).shuffle(examples)
    return examples


def main():
    root = Path(__file__).resolve().parent
    source = root / "train.csv"
    destination = root / "data" / "combined_train.csv"

    with source.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream)
        if tuple(next(reader, ())) != COLUMNS:
            raise ValueError(f"Unexpected columns in {source.name}. Expected {COLUMNS}.")
        original = list(reader)

    extra = payment_examples()
    destination.parent.mkdir(exist_ok=True)
    try:
        output = destination.open("x", encoding="utf-8-sig", newline="")
    except FileExistsError:
        print(f"Skipped {destination.relative_to(root)} because it already exists.")
        return

    with output:
        writer = csv.writer(output)
        writer.writerow(COLUMNS)
        writer.writerows(original)
        writer.writerows(extra)

    print(f"Wrote {destination.relative_to(root)} with {len(original) + len(extra):,} rows.")
    print(f"Kept {len(original):,} source rows and added 100 safe and 100 injection examples.")


if __name__ == "__main__":
    main()

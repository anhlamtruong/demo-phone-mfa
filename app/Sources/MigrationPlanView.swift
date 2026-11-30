import SwiftUI

struct MigrationPlanView: View {
    @ObservedObject var vm: DemoViewModel
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Review migration plan").font(.system(size: 25, weight: .bold))
            Text(vm.checkpointMessage).foregroundStyle(.secondary)
            ScrollView {
                if let plan = vm.migrationCheckpoint {
                    ForEach(plan.records) { record in
                        VStack(alignment: .leading, spacing: 5) {
                            Text(vm.labelForRecord(record)).fontWeight(.medium)
                            Text(record.stage.label).foregroundStyle(record.stage == .verified ? Color.green : Color.secondary)
                            if record.stage == .needsReconciliation {
                                Text("Check the prior service/import result before trying again.").font(.system(size: 12))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
            Text("\(vm.successCount) accounts verified at their service.").font(.system(size: 12))
            HStack {
                Button("Pause Plan") { vm.suspendMigrationPlan() }
                Button("Reopen Saved Progress") { vm.reopenMigrationPlan() }
                Button("Cancel Plan") { vm.suspendMigrationPlan(cancelled: true) }
            }
            HStack {
                Button("Back to Accounts") { vm.screen = .sources }
                Button("Open Setup Checklist") { vm.screen = .setup }
            }
        }
        .padding(28)
    }
}

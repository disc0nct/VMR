-- CreateIndex
CREATE UNIQUE INDEX "CommandNonce_task_device_action_attempt_key" ON "CommandNonce"("taskId", "deviceId", "action", "attempt");

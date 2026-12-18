(function () {
	const config = window.synchyExportConfig;

	if (!config) {
		return;
	}

	const form = document.querySelector("[data-synchy-export-form]");
	const runButton = document.querySelector("[data-synchy-run-export]");
	const progress = document.querySelector("[data-synchy-progress]");
	const progressBar = document.querySelector("[data-synchy-progress-bar]");
	const progressPhase = document.querySelector("[data-synchy-progress-phase]");
	const progressPercent = document.querySelector("[data-synchy-progress-percent]");
	const progressMessage = document.querySelector("[data-synchy-progress-message]");
	const progressDetail = document.querySelector("[data-synchy-progress-detail]");
	const stages = document.querySelector("[data-synchy-export-stages]");
	const packageNameInput = document.querySelector("[data-synchy-package-name]");
	const outputDirectoryInput = document.querySelector("[data-synchy-output-directory]");
	const defaultPathButton = document.querySelector("[data-synchy-use-default]");
	const archivePreview = document.querySelector("[data-synchy-archive-preview]");
	const installerPreview = document.querySelector("[data-synchy-installer-preview]");
	const manifestPreview = document.querySelector("[data-synchy-manifest-preview]");
	const browseButton = document.querySelector("[data-synchy-browse]");
	const modal = document.querySelector("[data-synchy-directory-modal]");
	const modalPath = document.querySelector("[data-synchy-directory-current]");
	const modalList = document.querySelector("[data-synchy-directory-list]");
	const modalCloseButtons = document.querySelectorAll("[data-synchy-modal-close]");
	const modalUpButton = document.querySelector("[data-synchy-directory-up]");
	const modalSelectButton = document.querySelector("[data-synchy-directory-select]");

	if (!form || !runButton || !packageNameInput || !outputDirectoryInput) {
		return;
	}

	let currentJob = config.currentJob || null;
	let currentBrowsePath = outputDirectoryInput.value || "./";
	let titleFlashTimer = null;
	let titleFlashState = false;
	let pendingReloadOnFocus = false;
	const originalTitle = document.title;

	const escapeHtml = (value) =>
		String(value)
			.replace(/&/g, "&amp;")
			.replace(/</g, "&lt;")
			.replace(/>/g, "&gt;")
			.replace(/"/g, "&quot;")
			.replace(/'/g, "&#039;");

	const slugifyPackageName = (value) => {
		const stripTimestamp = (name) => name.replace(/([-_. ]+\d{8}-\d{6})+$/, "");
		const trimmed = stripTimestamp(value.trim());
		const fallback = String(config.defaultPackageName || "synchy-export");
		const withoutExt = trimmed.replace(/\.(zip|php|json)$/gi, "");
		const slug = withoutExt
			.replace(/[^A-Za-z0-9._ -]+/g, "-")
			.trim()
			.replace(/\s+/g, "-")
			.replace(/-+/g, "-")
			.replace(/^[-_.]+|[-_.]+$/g, "")
			.toLowerCase();

		return `${stripTimestamp(slug) || fallback}-${config.packageTimestamp}`;
	};

	const stopTitleAttention = () => {
		if (titleFlashTimer) {
			window.clearInterval(titleFlashTimer);
			titleFlashTimer = null;
		}

		document.title = originalTitle;
		titleFlashState = false;
	};

	const startTitleAttention = (attentionTitle) => {
		if (!document.hidden && document.hasFocus()) {
			return;
		}

		if (titleFlashTimer) {
			return;
		}

		titleFlashTimer = window.setInterval(() => {
			document.title = titleFlashState ? originalTitle : attentionTitle;
			titleFlashState = !titleFlashState;
		}, 1000);
	};

	const notifyCompletionState = (title) => {
		if (!document.hidden && document.hasFocus()) {
			return;
		}

		startTitleAttention(title);
	};

	const handleWindowFocus = () => {
		if (document.hidden) {
			return;
		}

		stopTitleAttention();

		if (pendingReloadOnFocus) {
			pendingReloadOnFocus = false;
			window.setTimeout(() => window.location.reload(), 250);
		}
	};

	const updatePackagePreview = () => {
		const base = slugifyPackageName(packageNameInput.value || "");

		if (archivePreview) {
			archivePreview.textContent = `${base}.zip`;
		}

		if (installerPreview) {
			installerPreview.textContent = `${base}-installer.php`;
		}

		if (manifestPreview) {
			manifestPreview.textContent = `${base}-manifest.json`;
		}
	};

	const setRunningState = (isRunning) => {
		runButton.disabled = isRunning;
		runButton.textContent = isRunning ? "Exporting..." : "Run Full Export";
	};

	const setProgressDetail = (job) => {
		if (!progressDetail) {
			return;
		}

		const processed = Number(job.fileCursor || 0).toLocaleString();
		const total = Number(job.fileCount || 0).toLocaleString();
		progressDetail.textContent = `${config.strings.filesProcessed} ${processed} / ${total}`;
	};

	const renderStages = (job) => {
		if (!stages) {
			return;
		}

		const items = Array.isArray(job && job.stages) ? job.stages : Array.isArray(config.defaultStages) ? config.defaultStages : [];

		stages.innerHTML = items
			.map(
				(stage) => `
					<div class="synchy-export-stage is-${escapeHtml(stage.state || "pending")}">
						<span class="synchy-export-stage__indicator" aria-hidden="true"></span>
						<div class="synchy-export-stage__content">
							<strong>${escapeHtml(stage.label || "")}</strong>
							<span>${escapeHtml(stage.description || "")}</span>
						</div>
					</div>
				`
			)
			.join("");
	};

	const renderProgress = (job) => {
		if (!progress || !job) {
			return;
		}

		progress.classList.remove("is-hidden");

		if (progressBar) {
			progressBar.style.width = `${job.progress || 0}%`;
		}

		if (progressPhase) {
			progressPhase.textContent = job.phaseLabel || "Preparing";
		}

		if (progressPercent) {
			progressPercent.textContent = `${job.progress || 0}%`;
		}

		if (progressMessage) {
			progressMessage.textContent = job.message || "";
		}

		renderStages(job);
		setProgressDetail(job);
	};

	const request = async (payload) => {
		const body = new FormData();

		Object.entries(payload).forEach(([key, value]) => {
			if (value !== undefined && value !== null) {
				body.append(key, value);
			}
		});

		const response = await fetch(config.ajaxUrl, {
			method: "POST",
			credentials: "same-origin",
			body,
		});

		const json = await response.json();

		if (!response.ok || !json.success) {
			const message = json && json.data && json.data.message ? json.data.message : config.strings.unknownError;
			throw new Error(message);
		}

		return json.data;
	};

	const serializeExportOptions = () => {
		const formData = new FormData(form);
		const payload = {};

		formData.forEach((value, key) => {
			payload[key] = value;
		});

		payload.action = "synchy_start_export";
		payload.nonce = config.nonce;

		return payload;
	};

	const pollJob = async (jobId) => {
		try {
			const data = await request({
				action: "synchy_continue_export",
				nonce: config.nonce,
				job_id: jobId,
			});
			currentJob = data.job;
			renderProgress(currentJob);

			if (currentJob.status === "running") {
				window.setTimeout(() => pollJob(jobId), 600);
				return;
			}

			if (currentJob.status === "complete") {
				setRunningState(false);
				notifyCompletionState(config.strings.completeTitle);

				if (document.hidden || !document.hasFocus()) {
					pendingReloadOnFocus = true;
				} else {
					window.setTimeout(() => window.location.reload(), 900);
				}
				return;
			}

			setRunningState(false);
		} catch (error) {
			if (progressMessage) {
				progressMessage.textContent = error.message;
			}
			notifyCompletionState(config.strings.errorTitle);
			setRunningState(false);
		}
	};

	const openModal = () => {
		if (!modal) {
			return;
		}

		modal.classList.remove("is-hidden");
		modal.setAttribute("aria-hidden", "false");
	};

	const closeModal = () => {
		if (!modal) {
			return;
		}

		modal.classList.add("is-hidden");
		modal.setAttribute("aria-hidden", "true");
	};

	const renderDirectoryList = (payload) => {
		if (!modalList || !modalPath || !modalUpButton) {
			return;
		}

		currentBrowsePath = payload.currentPath || "./";
		modalPath.textContent = currentBrowsePath;
		modalUpButton.disabled = !payload.parentPath;
		modalUpButton.dataset.path = payload.parentPath || "";
		modalList.innerHTML = "";

		(payload.directories || []).forEach((directory) => {
			const button = document.createElement("button");
			button.type = "button";
			button.className = "synchy-directory-list__item";
			button.dataset.path = directory.path;
			button.textContent = directory.name;
			modalList.appendChild(button);
		});

		if (!payload.directories || payload.directories.length === 0) {
			const empty = document.createElement("p");
			empty.className = "synchy-directory-list__empty";
			empty.textContent = "No subfolders here.";
			modalList.appendChild(empty);
		}
	};

	const loadBrowsePath = async (path) => {
		try {
			const data = await request({
				action: "synchy_browse_export_directories",
				nonce: config.nonce,
				path,
			});
			renderDirectoryList(data);
		} catch (error) {
			if (modalList) {
				modalList.innerHTML = `<p class="synchy-directory-list__empty">${error.message}</p>`;
			}
		}
	};

	updatePackagePreview();
	renderStages(currentJob);

	packageNameInput.addEventListener("input", updatePackagePreview);

	if (defaultPathButton) {
		defaultPathButton.addEventListener("click", () => {
			outputDirectoryInput.value = defaultPathButton.dataset.defaultPath || "wp-content/uploads/synchy-backups/";
		});
	}

	runButton.addEventListener("click", async () => {
		try {
			setRunningState(true);
			renderProgress({
				phaseLabel: config.strings.preparingLabel,
				progress: 1,
				message: config.strings.startingExport,
				fileCursor: 0,
				fileCount: 0,
			});

			const data = await request(serializeExportOptions());
			currentJob = data.job;
			renderProgress(currentJob);
			pollJob(currentJob.id);
		} catch (error) {
			renderProgress({
				phaseLabel: config.strings.errorPhaseLabel,
				progress: 100,
				message: error.message,
				fileCursor: 0,
				fileCount: 0,
			});
			notifyCompletionState(config.strings.errorTitle);
			setRunningState(false);
		}
	});

	document.addEventListener("visibilitychange", handleWindowFocus);
	window.addEventListener("focus", handleWindowFocus);

	if (browseButton && modal) {
		browseButton.addEventListener("click", () => {
			openModal();
			loadBrowsePath(outputDirectoryInput.value || "./");
		});

		modalList.addEventListener("click", (event) => {
			const target = event.target;

			if (!(target instanceof HTMLElement) || !target.matches("[data-path]")) {
				return;
			}

			loadBrowsePath(target.dataset.path || "./");
		});

		modalUpButton.addEventListener("click", () => {
			if (modalUpButton.dataset.path) {
				loadBrowsePath(modalUpButton.dataset.path);
			}
		});

		modalSelectButton.addEventListener("click", () => {
			outputDirectoryInput.value = currentBrowsePath;
			closeModal();
		});

		modalCloseButtons.forEach((button) => {
			button.addEventListener("click", closeModal);
		});
	}

	if (currentJob && currentJob.status === "running" && currentJob.id) {
		setRunningState(true);
		renderProgress(currentJob);
		pollJob(currentJob.id);
	}

	// "Email me when done" autosaves on change -- it's a hero-level control the user expects to
	// stick immediately, not something that should wait for the full Export Settings form submit.
	const notifyCheckbox = document.querySelector('input[name="synchy_export_options[notify_email_enabled]"]');
	const notifyEmailInput = document.querySelector('input[name="synchy_export_options[notify_email_address]"]');

	if (notifyCheckbox && notifyEmailInput) {
		const autosaveNotify = async () => {
			try {
				await request({
					action: "synchy_export_notify_autosave",
					nonce: config.nonce,
					notify_email_enabled: notifyCheckbox.checked ? "1" : "",
					notify_email_address: notifyEmailInput.value,
				});
			} catch (error) {
				// Silent failure is acceptable here -- this is a background convenience save, not
				// a blocking action; the full Export Settings form is still there as a fallback.
			}
		};

		notifyCheckbox.addEventListener("change", autosaveNotify);
		notifyEmailInput.addEventListener("change", autosaveNotify);
	}

	// Quick links menu (Run Export Locally with DDEV / Import Export into Hostinger / What Import
	// Does) -- each is a plain <details> dropdown with no native Escape-to-close or click-outside
	// behavior, so wire both up here.
	const quickLinks = document.querySelectorAll(".synchy-quick-link");

	if (quickLinks.length > 0) {
		document.addEventListener("keydown", (event) => {
			if (event.key !== "Escape") {
				return;
			}

			quickLinks.forEach((link) => {
				if (link.open) {
					link.open = false;
				}
			});
		});

		document.addEventListener("click", (event) => {
			quickLinks.forEach((link) => {
				if (link.open && !link.contains(event.target)) {
					link.open = false;
				}
			});
		});
	}
})();

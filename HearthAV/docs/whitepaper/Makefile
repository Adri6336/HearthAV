# Build HearthAV Whitepapers (requires TeX Live with pdflatex + bibtex)
MAIN = expert_hearthav_whitepaper
USER_MAIN = end_user_hearthav_whitepaper

all: expert end-user

expert: $(MAIN).pdf

end-user: $(USER_MAIN).pdf

$(MAIN).pdf: $(MAIN).tex references.bib
	pdflatex -interaction=nonstopmode $(MAIN).tex
	bibtex $(MAIN)
	pdflatex -interaction=nonstopmode $(MAIN).tex
	pdflatex -interaction=nonstopmode $(MAIN).tex

$(USER_MAIN).pdf: $(USER_MAIN).tex
	pdflatex -interaction=nonstopmode $(USER_MAIN).tex
	pdflatex -interaction=nonstopmode $(USER_MAIN).tex

clean:
	rm -f $(MAIN).aux $(MAIN).bbl $(MAIN).blg $(MAIN).log $(MAIN).out $(MAIN).toc
	rm -f $(USER_MAIN).aux $(USER_MAIN).log $(USER_MAIN).out $(USER_MAIN).toc

.PHONY: all expert end-user clean

##
## EPITECH PROJECT, 2026
## my_PGP
## File description:
## Makefile
##

NAME = my_pgp
MODULE_MAIN = src.main

define WRAPPER_MAIN
#!/bin/bash
exec python3 -m $(MODULE_MAIN) "$$@"
endef

export WRAPPER_MAIN

all: $(NAME)

$(NAME):
	@echo "$$WRAPPER_MAIN" > $(NAME)
	@chmod +x $(NAME)

clean:
	find . -name "__pycache__" -exec rm -rf {} +
	find . -name "*.pyc" -delete

fclean: clean
	rm -f $(NAME)

re: fclean all

dashboard:
	streamlit run dashboard.py

.PHONY: all clean fclean re dashboard
